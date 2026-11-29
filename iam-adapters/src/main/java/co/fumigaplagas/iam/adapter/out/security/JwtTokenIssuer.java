package co.fumigaplagas.iam.adapter.out.security;

import co.fumigaplagas.iam.application.port.out.TokenIssuer;
import co.fumigaplagas.iam.domain.model.User;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import javax.crypto.SecretKey;

/** JWT HS256 con rol y, segun el rol, customerId o technicianId (lo usan los demas modulos para filtrar, RN-IAM-02). */
public class JwtTokenIssuer implements TokenIssuer {
    private final SecretKey key;
    private final Duration ttl;
    private final Clock clock;

    public JwtTokenIssuer(String secret, Duration ttl, Clock clock) {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("FUMIGA_JWT_SECRET debe tener al menos 32 bytes");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.ttl = ttl;
        this.clock = clock;
    }

    @Override
    public IssuedToken issue(User user) {
        return issue(user, List.of());
    }

    /** RN-IAM-02: para un cliente, el claim "sites" lleva las sedes que puede ver. */
    @Override
    public IssuedToken issue(User user, List<UUID> siteIds) {
        Instant now = clock.instant();
        var builder = Jwts.builder()
                .subject(user.id().toString())
                .claim("role", user.role().name())
                .claim("name", user.fullName())
                .issuer("fumiga-plagas")
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(ttl)));
        if (user.customerId() != null) builder.claim("customerId", user.customerId().toString());
        if (user.technicianId() != null) builder.claim("technicianId", user.technicianId().toString());
        if (user.customerId() != null) builder.claim("sites", siteIds.stream().map(UUID::toString).toList());
        return new IssuedToken(builder.signWith(key).compact(), ttl.toSeconds());
    }
}
