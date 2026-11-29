package co.fumigaplagas.iam.application.usecase;

import co.fumigaplagas.iam.application.port.out.AccountLinkStore;
import co.fumigaplagas.iam.application.port.out.AccountLinkStore.Link;
import co.fumigaplagas.iam.application.port.out.AccountLinkStore.Purpose;
import co.fumigaplagas.iam.application.port.out.EventPublisher;
import co.fumigaplagas.iam.application.port.out.PasswordHasher;
import co.fumigaplagas.iam.application.port.out.UserAdministration;
import co.fumigaplagas.iam.application.port.out.UserRepository;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.iam.domain.model.PasswordPolicy;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * RN-IAM-04 con correo (reemplaza ADR-006): invitacion con enlace para crear la clave (HU-ADM-002) y recuperacion de la
 * clave por el propio usuario (HU-IAM-001). El correo lo envia notifications-service al recibir el evento.
 */
public class AccountLinks {
    public static final Duration INVITE_TTL = Duration.ofHours(72);
    public static final Duration RESET_TTL = Duration.ofHours(1);

    private final AccountLinkStore links;
    private final UserAdministration users;
    private final UserRepository byEmail;
    private final PasswordHasher hasher;
    private final EventPublisher events;
    private final Supplier<String> tokens;
    private final Clock clock;
    private final String publicWebUrl;

    public AccountLinks(AccountLinkStore links, UserAdministration users, UserRepository byEmail, PasswordHasher hasher,
                        EventPublisher events, Supplier<String> tokens, Clock clock, String publicWebUrl) {
        this.links = links;
        this.users = users;
        this.byEmail = byEmail;
        this.hasher = hasher;
        this.events = events;
        this.tokens = tokens;
        this.clock = clock;
        this.publicWebUrl = publicWebUrl.replaceAll("/+$", "");
    }

    /** Envia (o reenvia) la invitacion de un usuario. Devuelve el enlace por si el correo no llega. */
    public String invite(User user) {
        String link = issue(user, Purpose.INVITE, INVITE_TTL, "/activar/");
        events.publish("iam.user.invited", Map.of("email", user.email(), "fullName", user.fullName(), "role", user.role().name(),
                "link", link, "expiresInHours", INVITE_TTL.toHours()));
        return link;
    }

    /**
     * HU-IAM-001: siempre responde igual, exista o no el correo (no revela que cuentas existen). Un usuario que aun no activa
     * su cuenta recibe de nuevo la invitacion (asi tambien arranca el primer administrador en produccion).
     */
    public void requestReset(String email) {
        if (email == null || email.isBlank()) return;
        Optional<User> user = byEmail.findByEmail(email.trim().toLowerCase(Locale.ROOT)).filter(u -> u.status() != UserStatus.INACTIVE);
        user.ifPresent(u -> {
            if (u.status() == UserStatus.INVITED) {
                invite(u);
                return;
            }
            String link = issue(u, Purpose.RESET, RESET_TTL, "/restablecer/");
            events.publish("iam.password.reset-requested", Map.of("email", u.email(), "fullName", u.fullName(), "link", link,
                    "expiresInMinutes", RESET_TTL.toMinutes()));
        });
    }

    public record LinkInfo(Purpose purpose, String email, String fullName) {}

    /** Para saludar en la pagina del enlace. Un enlace vencido o usado no existe. */
    public LinkInfo describe(String token) {
        Link l = usable(token);
        User u = users.findById(l.userId()).orElseThrow(AccountLinks::invalidLink);
        return new LinkInfo(l.purpose(), u.email(), u.fullName());
    }

    /** Crea o cambia la clave con el enlace. Activa la cuenta invitada. El enlace queda usado. */
    public void complete(String token, String newPassword) {
        Link l = usable(token);
        PasswordPolicy.check(newPassword);
        User u = users.findById(l.userId()).orElseThrow(AccountLinks::invalidLink);
        if (u.status() == UserStatus.INACTIVE) throw IamException.invalid("IAM_USER_INACTIVE", "Tu usuario esta desactivado. Habla con el administrador.");
        users.updatePassword(u.id(), hasher.hash(newPassword), false);
        if (u.status() != UserStatus.ACTIVE) users.updateStatus(u.id(), UserStatus.ACTIVE);
        links.markUsed(l.id());
    }

    private String issue(User user, Purpose purpose, Duration ttl, String path) {
        links.revokeOpen(user.id(), purpose);
        String token = tokens.get();
        links.create(user.id(), purpose, sha256(token), clock.instant().plus(ttl));
        return publicWebUrl + path + token;
    }

    private Link usable(String token) {
        if (token == null || token.isBlank()) throw invalidLink();
        return links.findUsable(sha256(token), clock.instant()).orElseThrow(AccountLinks::invalidLink);
    }

    private static IamException invalidLink() {
        return IamException.notFound("IAM_LINK_INVALID", "El enlace no es valido o ya vencio. Pide uno nuevo.");
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
