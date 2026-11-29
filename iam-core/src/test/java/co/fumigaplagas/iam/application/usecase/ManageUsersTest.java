package co.fumigaplagas.iam.application.usecase;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import co.fumigaplagas.iam.application.port.out.PasswordHasher;
import co.fumigaplagas.iam.application.port.out.UserAdministration;
import co.fumigaplagas.iam.application.usecase.ManageUsers.CreateCommand;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ManageUsersTest {
    final Map<UUID, User> users = new HashMap<>();
    final Map<UUID, List<UUID>> sites = new HashMap<>();
    int generated = 0;

    final UserAdministration repo = new UserAdministration() {
        public List<UserRecord> findAll() { return users.values().stream().map(u -> new UserRecord(u, sites.getOrDefault(u.id(), List.of()), null)).toList(); }
        public Optional<User> findById(UUID id) { return Optional.ofNullable(users.get(id)); }
        public boolean existsByEmail(String email) { return users.values().stream().anyMatch(u -> u.email().equals(email)); }
        public void insert(User u, List<UUID> s) { users.put(u.id(), u); sites.put(u.id(), new ArrayList<>(s)); }
        public void updateStatus(UUID id, UserStatus st) { User u = users.get(id); users.put(id, new User(id, u.email(), u.passwordHash(), u.fullName(), u.role(), st, u.customerId(), u.technicianId(), u.mustChangePassword())); }
        public void updatePassword(UUID id, String hash, boolean must) { User u = users.get(id); users.put(id, new User(id, u.email(), hash, u.fullName(), u.role(), u.status(), u.customerId(), u.technicianId(), must)); }
        public void replaceSites(UUID id, List<UUID> s) { sites.put(id, s); }
    };
    final PasswordHasher hasher = new PasswordHasher() {
        public boolean matches(String raw, String hash) { return hash.equals("hash:" + raw); }
        public String hash(String raw) { return "hash:" + raw; }
    };
    final ManageUsers manage = new ManageUsers(repo, hasher, () -> "Temporal" + (++generated) + "x9");

    @Test
    void creaUnClienteConSusSedesYClaveTemporalQueDebeCambiar() {
        UUID customer = UUID.randomUUID(), site = UUID.randomUUID();
        var created = manage.create(new CreateCommand(" Ana@EmpresaEjemplo.co ", "Ana Ruiz", Role.CUSTOMER, customer, null, List.of(site)));

        assertEquals("Temporal1x9", created.temporaryPassword());
        User u = created.user().user();
        assertEquals("ana@empresaejemplo.co", u.email());
        assertEquals(UserStatus.ACTIVE, u.status());
        assertTrue(u.mustChangePassword());
        assertEquals("hash:Temporal1x9", u.passwordHash()); // nunca en claro
        assertEquals(List.of(site), sites.get(u.id()));
    }

    @Test
    void reglasDeAlta() {
        assertEquals("IAM_CUSTOMER_REQUIRED", assertThrows(IamException.class,
                () -> manage.create(new CreateCommand("a@b.co", "A", Role.CUSTOMER, null, null, null))).code());
        assertEquals("IAM_TECHNICIAN_REQUIRED", assertThrows(IamException.class,
                () -> manage.create(new CreateCommand("t@b.co", "T", Role.TECHNICIAN, null, null, null))).code());
        assertEquals("IAM_EMAIL", assertThrows(IamException.class,
                () -> manage.create(new CreateCommand("no-es-correo", "X", Role.ADMIN, null, null, null))).code());
        manage.create(new CreateCommand("admin2@fp.co", "Admin Dos", Role.ADMIN, null, null, null));
        assertEquals("IAM_EMAIL_TAKEN", assertThrows(IamException.class,
                () -> manage.create(new CreateCommand("ADMIN2@fp.co", "Otro", Role.ADMIN, null, null, null))).code());
    }

    @Test
    void elUsuarioCambiaSuClaveTemporalConLaPoliticaDeClaves() {
        var created = manage.create(new CreateCommand("roberto2@fp.co", "Roberto", Role.TECHNICIAN, null, UUID.randomUUID(), null));
        UUID id = created.user().user().id();

        assertEquals("IAM_WRONG_PASSWORD", assertThrows(IamException.class, () -> manage.changePassword(id, "otra", "NuevaClave2026")).code());
        assertEquals("IAM_WEAK_PASSWORD", assertThrows(IamException.class, () -> manage.changePassword(id, "Temporal1x9", "corta1")).code());
        assertEquals("IAM_WEAK_PASSWORD", assertThrows(IamException.class, () -> manage.changePassword(id, "Temporal1x9", "sinnumerosaqui")).code());

        manage.changePassword(id, "Temporal1x9", "NuevaClave2026");
        assertFalse(users.get(id).mustChangePassword());

        String reset = manage.resetPassword(id).temporaryPassword();
        assertEquals("Temporal2x9", reset);
        assertTrue(users.get(id).mustChangePassword());
    }

    @Test
    void unAdministradorNoSeDesactivaASiMismo() {
        UUID admin = manage.create(new CreateCommand("jefe@fp.co", "Jefe", Role.ADMIN, null, null, null)).user().user().id();
        assertEquals("IAM_SELF_DEACTIVATE", assertThrows(IamException.class, () -> manage.setActive(admin, false, admin)).code());
        manage.setActive(admin, false, UUID.randomUUID());
        assertEquals(UserStatus.INACTIVE, users.get(admin).status());
    }
}
