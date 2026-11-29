package co.fumigaplagas.iam.application.usecase;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import co.fumigaplagas.iam.application.port.out.AccountLinkStore;
import co.fumigaplagas.iam.application.port.out.PasswordHasher;
import co.fumigaplagas.iam.application.port.out.UserAdministration;
import co.fumigaplagas.iam.application.usecase.ManageUsers.CreateCommand;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AccountLinksTest {
    record Stored(UUID id, UUID userId, AccountLinkStore.Purpose purpose, String hash, Instant expires, boolean[] used) {}

    final Map<UUID, User> users = new HashMap<>();
    final List<Stored> stored = new ArrayList<>();
    final List<Map<String, Object>> events = new ArrayList<>();
    final List<String> types = new ArrayList<>();
    Instant now = Instant.parse("2026-11-29T15:00:00Z");
    int n = 0;

    final UserAdministration admin = new UserAdministration() {
        public List<UserRecord> findAll() { return List.of(); }
        public Optional<User> findById(UUID id) { return Optional.ofNullable(users.get(id)); }
        public boolean existsByEmail(String e) { return users.values().stream().anyMatch(u -> u.email().equals(e)); }
        public void insert(User u, List<UUID> s) { users.put(u.id(), u); }
        public void updateStatus(UUID id, UserStatus st) { User u = users.get(id); users.put(id, new User(id, u.email(), u.passwordHash(), u.fullName(), u.role(), st, u.customerId(), u.technicianId(), u.mustChangePassword())); }
        public void updatePassword(UUID id, String h, boolean must) { User u = users.get(id); users.put(id, new User(id, u.email(), h, u.fullName(), u.role(), u.status(), u.customerId(), u.technicianId(), must)); }
        public void replaceSites(UUID id, List<UUID> s) {}
    };
    final AccountLinkStore store = new AccountLinkStore() {
        public void create(UUID userId, Purpose p, String hash, Instant exp) { stored.add(new Stored(UUID.randomUUID(), userId, p, hash, exp, new boolean[] {false})); }
        public Optional<Link> findUsable(String hash, Instant at) {
            return stored.stream().filter(s -> s.hash().equals(hash) && !s.used()[0] && s.expires().isAfter(at)).findFirst()
                    .map(s -> new Link(s.id(), s.userId(), s.purpose()));
        }
        public void markUsed(UUID id) { stored.stream().filter(s -> s.id().equals(id)).forEach(s -> s.used()[0] = true); }
        public void revokeOpen(UUID userId, Purpose p) { stored.stream().filter(s -> s.userId().equals(userId) && s.purpose() == p).forEach(s -> s.used()[0] = true); }
    };
    final PasswordHasher hasher = new PasswordHasher() {
        public boolean matches(String raw, String hash) { return ("hash:" + raw).equals(hash); }
        public String hash(String raw) { return "hash:" + raw; }
    };
    final AccountLinks links = new AccountLinks(store, admin,
            email -> users.values().stream().filter(u -> u.email().equals(email)).findFirst(), hasher,
            (type, data) -> { types.add(type); events.add(data); }, () -> "tok" + (++n), Clock.fixed(now, ZoneOffset.UTC), "https://app.fp.co/") {
    };
    final ManageUsers manage = new ManageUsers(admin, hasher, () -> "Temporal1x9", links);

    static String token(String link) {
        return link.substring(link.lastIndexOf('/') + 1);
    }

    @Test
    void conCorreoElUsuarioQuedaInvitadoSinClaveYActivaSuCuentaConElEnlace() {
        var created = manage.create(new CreateCommand("ana@ee.co", "Ana Ruiz", Role.CUSTOMER, UUID.randomUUID(), null, List.of()));
        User u = created.user().user();
        assertNull(created.temporaryPassword());
        assertEquals(UserStatus.INVITED, u.status());
        assertNull(u.passwordHash());
        assertEquals("https://app.fp.co/activar/tok1", created.link());
        assertEquals(List.of("iam.user.invited"), types);
        assertEquals("ana@ee.co", events.get(0).get("email"));
        assertTrue(stored.stream().noneMatch(s -> s.hash().equals("tok1"))); // solo se guarda el hash

        assertEquals("Ana Ruiz", links.describe("tok1").fullName());
        links.complete("tok1", "AnaRuiz2026segura");
        User active = users.get(u.id());
        assertEquals(UserStatus.ACTIVE, active.status());
        assertEquals("hash:AnaRuiz2026segura", active.passwordHash());
        assertFalse(active.mustChangePassword());
        assertEquals("IAM_LINK_INVALID", assertThrows(IamException.class, () -> links.complete("tok1", "OtraClave2026x")).code()); // un solo uso
    }

    @Test
    void recuperarLaClaveNoRevelaSiElCorreoExisteYElEnlaceVence() {
        User u = new User(UUID.randomUUID(), "roberto@fp.co", "hash:vieja", "Roberto", Role.TECHNICIAN, UserStatus.ACTIVE, null, UUID.randomUUID(), false);
        users.put(u.id(), u);

        links.requestReset("nadie@fp.co"); // no existe: no pasa nada visible
        assertTrue(types.isEmpty());
        links.requestReset(" Roberto@FP.co ");
        assertEquals(List.of("iam.password.reset-requested"), types);
        assertTrue(((String) events.get(0).get("link")).endsWith("/restablecer/tok1"));

        links.requestReset("roberto@fp.co"); // el enlace anterior deja de servir
        assertThrows(IamException.class, () -> links.complete("tok1", "NuevaClave2026x"));
        assertEquals("IAM_WEAK_PASSWORD", assertThrows(IamException.class, () -> links.complete("tok2", "corta")).code());

        // vence a la hora (RESET_TTL)
        Stored second = stored.get(stored.size() - 1);
        assertEquals(now.plus(Duration.ofHours(1)), second.expires());
    }

    @Test
    void conCorreoNuevaClaveReenviaInvitacionOMandaEnlaceDeRestablecer() {
        var invited = manage.create(new CreateCommand("carlos@fp.co", "Carlos", Role.ADMIN, null, null, null)).user().user();
        var again = manage.resetPassword(invited.id());
        assertEquals("https://app.fp.co/activar/tok2", again.link());
        assertNull(again.temporaryPassword());

        links.complete("tok2", "CarlosClave2026");
        var reset = manage.resetPassword(invited.id());
        assertEquals("carlos@fp.co", reset.emailedTo());
        assertEquals("iam.password.reset-requested", types.get(types.size() - 1));
    }

    @Test
    void unInvitadoQuePideRecuperarLaClaveRecibeOtraVezLaInvitacion() {
        User u = new User(UUID.randomUUID(), "admin@fp.co", null, "Admin", Role.ADMIN, UserStatus.INVITED, null, null, false);
        users.put(u.id(), u);
        links.requestReset("admin@fp.co");
        assertEquals(List.of("iam.user.invited"), types);
        links.complete("tok1", "AdminClave2026");
        assertEquals(UserStatus.ACTIVE, users.get(u.id()).status());
    }
}
