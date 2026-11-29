package co.fumigaplagas.iam.adapter.out.persistence;

import co.fumigaplagas.iam.application.port.out.AccountLinkStore;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/** iam.invitation (iam/001 + 003): enlaces de invitacion y de restablecer clave. Solo se guarda el hash. */
public class JdbcAccountLinkStore implements AccountLinkStore {
    private final JdbcTemplate jdbc;

    public JdbcAccountLinkStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void create(UUID userId, Purpose purpose, String tokenHash, Instant expiresAt) {
        jdbc.update("INSERT INTO iam.invitation (id, user_id, token_hash, expires_at, purpose) VALUES (?, ?, ?, ?, ?)",
                UUID.randomUUID(), userId, tokenHash, Timestamp.from(expiresAt), purpose.name().toLowerCase(Locale.ROOT));
    }

    @Override
    public Optional<Link> findUsable(String tokenHash, Instant now) {
        return jdbc.query("SELECT id, user_id, purpose FROM iam.invitation WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?",
                (rs, n) -> new Link(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class),
                        Purpose.valueOf(rs.getString("purpose").toUpperCase(Locale.ROOT))),
                tokenHash, Timestamp.from(now)).stream().findFirst();
    }

    @Override
    public void markUsed(UUID linkId) {
        jdbc.update("UPDATE iam.invitation SET accepted_at = now() WHERE id = ?", linkId);
    }

    @Override
    public void revokeOpen(UUID userId, Purpose purpose) {
        jdbc.update("UPDATE iam.invitation SET accepted_at = now() WHERE user_id = ? AND purpose = ? AND accepted_at IS NULL",
                userId, purpose.name().toLowerCase(Locale.ROOT));
    }
}
