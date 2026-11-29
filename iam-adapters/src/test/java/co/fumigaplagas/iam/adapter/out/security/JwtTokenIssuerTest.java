package co.fumigaplagas.iam.adapter.out.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JwtTokenIssuerTest {
    private static final String SECRET = "test-secret-de-al-menos-32-bytes-ok";

    @Test
    void elTokenDeUnClienteLlevaRolYCustomerId() {
        UUID customer = UUID.randomUUID();
        User u = new User(UUID.randomUUID(), "c@x.co", "h", "Carlos Mendoza", Role.CUSTOMER,
                UserStatus.ACTIVE, customer, null, false);
        UUID site = UUID.randomUUID();
        var token = new JwtTokenIssuer(SECRET, Duration.ofHours(8), Clock.systemUTC()).issue(u, java.util.List.of(site));

        var claims = Jwts.parser().verifyWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8)))
                .build().parseSignedClaims(token.value()).getPayload();
        assertEquals("CUSTOMER", claims.get("role"));
        assertEquals(customer.toString(), claims.get("customerId"));
        assertEquals(8 * 3600, token.expiresInSeconds());
        assertEquals(java.util.List.of(site.toString()), claims.get("sites")); // RN-IAM-02
    }

    @Test
    void rechazaSecretoCorto() {
        assertThrows(IllegalStateException.class,
                () -> new JwtTokenIssuer("corto", Duration.ofHours(1), Clock.systemUTC()));
    }
}
