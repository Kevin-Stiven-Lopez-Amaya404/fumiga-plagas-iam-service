package co.fumigaplagas.iam.application.usecase;

import co.fumigaplagas.iam.application.port.out.PasswordHasher;
import co.fumigaplagas.iam.application.port.out.UserAdministration;
import co.fumigaplagas.iam.application.port.out.UserAdministration.UserRecord;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.iam.domain.model.PasswordPolicy;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * HU-ADM-002 (adaptada, ADR-006): el administrador crea usuarios y les asigna rol (y sedes, si son clientes).
 * Sin proveedor de correo, el sistema genera una clave temporal que se ve una sola vez; el usuario la cambia al entrar.
 * HU-IAM-001 provisional: "restablecer clave" la hace el administrador con otra clave temporal.
 */
public class ManageUsers {
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private final UserAdministration users;
    private final PasswordHasher hasher;
    private final Supplier<String> temporaryPasswords;
    /** null = sin correo (ADR-006, clave temporal); con correo = invitacion por enlace (RN-IAM-04). */
    private final AccountLinks links;

    public ManageUsers(UserAdministration users, PasswordHasher hasher, Supplier<String> temporaryPasswords) {
        this(users, hasher, temporaryPasswords, null);
    }

    public ManageUsers(UserAdministration users, PasswordHasher hasher, Supplier<String> temporaryPasswords, AccountLinks links) {
        this.users = users;
        this.hasher = hasher;
        this.temporaryPasswords = temporaryPasswords;
        this.links = links;
    }

    public record CreateCommand(String email, String fullName, Role role, UUID customerId, UUID technicianId, List<UUID> siteIds) {}

    /**
     * Sin correo: temporaryPassword (se ve una sola vez, no se guarda en claro). Con correo: emailedTo y link
     * (el enlace se muestra al admin por si el correo no llega).
     */
    public record WithPassword(UserRecord user, String temporaryPassword, String emailedTo, String link) {}

    public List<UserRecord> list() {
        return users.findAll();
    }

    public WithPassword create(CreateCommand c) {
        String email = c.email() == null ? "" : c.email().trim().toLowerCase(Locale.ROOT);
        if (!EMAIL.matcher(email).matches()) throw IamException.invalid("IAM_EMAIL", "Correo invalido");
        if (c.fullName() == null || c.fullName().isBlank()) throw IamException.invalid("IAM_NAME", "Indica el nombre completo");
        if (c.role() == null) throw IamException.invalid("IAM_ROLE", "Indica el rol");
        if (c.role() == Role.CUSTOMER && c.customerId() == null) {
            throw IamException.invalid("IAM_CUSTOMER_REQUIRED", "Un usuario cliente debe pertenecer a un cliente (RN-IAM-02)");
        }
        if (c.role() == Role.TECHNICIAN && c.technicianId() == null) {
            throw IamException.invalid("IAM_TECHNICIAN_REQUIRED", "Un usuario tecnico debe estar ligado a un tecnico registrado");
        }
        if (users.existsByEmail(email)) throw IamException.conflict("IAM_EMAIL_TAKEN", "Ya existe un usuario con el correo " + email);
        List<UUID> sites = c.role() == Role.CUSTOMER && c.siteIds() != null ? List.copyOf(c.siteIds()) : List.of();
        UUID customer = c.role() == Role.CUSTOMER ? c.customerId() : null;
        UUID technician = c.role() == Role.TECHNICIAN ? c.technicianId() : null;
        if (links != null) {
            // RN-IAM-04: invitado sin clave; la crea el mismo usuario con el enlace del correo
            User invited = new User(UUID.randomUUID(), email, null, c.fullName().trim(), c.role(), UserStatus.INVITED, customer, technician, false);
            users.insert(invited, sites);
            return new WithPassword(new UserRecord(invited, sites, null), null, email, links.invite(invited));
        }
        String temporary = temporaryPasswords.get();
        User user = new User(UUID.randomUUID(), email, hasher.hash(temporary), c.fullName().trim(), c.role(), UserStatus.ACTIVE,
                customer, technician, true);
        users.insert(user, sites);
        return new WithPassword(new UserRecord(user, sites, null), temporary, null, null);
    }

    /** Un administrador no se puede desactivar a si mismo (se quedaria sin acceso). */
    public void setActive(UUID id, boolean active, UUID actingUserId) {
        User u = get(id);
        if (!active && id.equals(actingUserId)) throw IamException.invalid("IAM_SELF_DEACTIVATE", "No puedes desactivar tu propio usuario");
        users.updateStatus(u.id(), active ? UserStatus.ACTIVE : UserStatus.INACTIVE);
    }

    /** Sin correo: nueva clave temporal. Con correo: reenvia la invitacion (si aun no la activa) o un enlace para restablecer. */
    public WithPassword resetPassword(UUID id) {
        User u = get(id);
        UserRecord rec = new UserRecord(u, List.of(), null);
        if (links != null) {
            if (u.status() == UserStatus.INVITED) return new WithPassword(rec, null, u.email(), links.invite(u));
            links.requestReset(u.email());
            return new WithPassword(rec, null, u.email(), null);
        }
        String temporary = temporaryPasswords.get();
        users.updatePassword(u.id(), hasher.hash(temporary), true);
        return new WithPassword(rec, temporary, null, null);
    }

    public void setSites(UUID id, List<UUID> siteIds) {
        User u = get(id);
        if (u.role() != Role.CUSTOMER) throw IamException.invalid("IAM_SITES_ONLY_CUSTOMER", "Solo los usuarios cliente tienen sedes asignadas");
        users.replaceSites(id, siteIds == null ? List.of() : List.copyOf(siteIds));
    }

    /** Cambio de clave del propio usuario (obligatorio tras una clave temporal). */
    public void changePassword(UUID userId, String current, String next) {
        User u = get(userId);
        if (current == null || !hasher.matches(current, u.passwordHash())) {
            throw IamException.invalid("IAM_WRONG_PASSWORD", "La clave actual no es correcta");
        }
        PasswordPolicy.check(next);
        if (next.equals(current)) throw IamException.invalid("IAM_SAME_PASSWORD", "La nueva clave debe ser distinta a la actual");
        users.updatePassword(userId, hasher.hash(next), false);
    }

    private User get(UUID id) {
        return users.findById(id).orElseThrow(() -> IamException.notFound("IAM_USER_NOT_FOUND", "Usuario no encontrado"));
    }
}
