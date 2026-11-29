package co.fumigaplagas.iam.adapter.out.persistence;

import co.fumigaplagas.iam.application.port.out.UserRepository;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/** Esquema iam (fumiga-plagas-db/iam). Solo este modulo lee iam.*. */
public class JdbcUserRepository implements UserRepository {
    private final JdbcTemplate jdbc;

    public JdbcUserRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return jdbc.query("""
                SELECT id, email, password_hash, full_name, role, status, customer_id, technician_id
                FROM iam.app_user WHERE email = ?
                """, (rs, i) -> new User(
                        rs.getObject("id", UUID.class),
                        rs.getString("email"),
                        rs.getString("password_hash"),
                        rs.getString("full_name"),
                        Role.valueOf(rs.getString("role").toUpperCase(Locale.ROOT)),
                        UserStatus.valueOf(rs.getString("status").toUpperCase(Locale.ROOT)),
                        rs.getObject("customer_id", UUID.class),
                        rs.getObject("technician_id", UUID.class)),
                normalizedEmail).stream().findFirst();
    }
}
