package co.fumigaplagas.iam.adapter.out.persistence;

import co.fumigaplagas.iam.application.port.out.UserAdministration;
import co.fumigaplagas.iam.application.port.out.UserRepository;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/** Esquema iam (fumiga-plagas-iam-db). */
public class JdbcUserRepository implements UserRepository, UserAdministration {
    private static final String COLUMNS =
            "id, email, password_hash, full_name, role, status, customer_id, technician_id, must_change_password, last_login_at";

    private final JdbcTemplate jdbc;

    public JdbcUserRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return jdbc.query("SELECT " + COLUMNS + " FROM iam.app_user WHERE email = ?", (rs, i) -> map(rs), normalizedEmail)
                .stream().findFirst();
    }

    @Override
    public void recordLogin(UUID userId) {
        jdbc.update("UPDATE iam.app_user SET last_login_at = now() WHERE id = ?", userId);
    }

    @Override
    public List<UUID> sitesOf(UUID userId) {
        return jdbc.queryForList("SELECT site_id FROM iam.user_site_access WHERE user_id = ?", UUID.class, userId);
    }

    @Override
    public List<UserRecord> findAll() {
        Map<UUID, List<UUID>> sites = new HashMap<>();
        jdbc.query("SELECT user_id, site_id FROM iam.user_site_access", rs -> {
            sites.computeIfAbsent(rs.getObject("user_id", UUID.class), k -> new ArrayList<>()).add(rs.getObject("site_id", UUID.class));
        });
        return jdbc.query("SELECT " + COLUMNS + " FROM iam.app_user ORDER BY role, full_name", (rs, i) -> {
            Timestamp last = rs.getTimestamp("last_login_at");
            User u = map(rs);
            return new UserRecord(u, sites.getOrDefault(u.id(), List.of()), last == null ? null : last.toInstant());
        });
    }

    @Override
    public Optional<User> findById(UUID id) {
        return jdbc.query("SELECT " + COLUMNS + " FROM iam.app_user WHERE id = ?", (rs, i) -> map(rs), id).stream().findFirst();
    }

    @Override
    public boolean existsByEmail(String normalizedEmail) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM iam.app_user WHERE email = ?)", Boolean.class, normalizedEmail));
    }

    @Override
    public void insert(User u, List<UUID> siteIds) {
        jdbc.update("INSERT INTO iam.app_user (id, email, password_hash, full_name, role, status, customer_id, technician_id, must_change_password) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                u.id(), u.email(), u.passwordHash(), u.fullName(), u.role().name().toLowerCase(Locale.ROOT),
                u.status().name().toLowerCase(Locale.ROOT), u.customerId(), u.technicianId(), u.mustChangePassword());
        replaceSites(u.id(), siteIds);
    }

    @Override
    public void updateStatus(UUID id, UserStatus status) {
        jdbc.update("UPDATE iam.app_user SET status = ?, updated_at = now() WHERE id = ?", status.name().toLowerCase(Locale.ROOT), id);
    }

    @Override
    public void updatePassword(UUID id, String passwordHash, boolean mustChange) {
        jdbc.update("UPDATE iam.app_user SET password_hash = ?, must_change_password = ?, updated_at = now() WHERE id = ?",
                passwordHash, mustChange, id);
    }

    @Override
    public void replaceSites(UUID id, List<UUID> siteIds) {
        jdbc.update("DELETE FROM iam.user_site_access WHERE user_id = ?", id);
        for (UUID site : siteIds) jdbc.update("INSERT INTO iam.user_site_access (user_id, site_id) VALUES (?, ?)", id, site);
    }

    private static User map(ResultSet rs) throws SQLException {
        return new User(
                rs.getObject("id", UUID.class),
                rs.getString("email"),
                rs.getString("password_hash"),
                rs.getString("full_name"),
                Role.valueOf(rs.getString("role").toUpperCase(Locale.ROOT)),
                UserStatus.valueOf(rs.getString("status").toUpperCase(Locale.ROOT)),
                rs.getObject("customer_id", UUID.class),
                rs.getObject("technician_id", UUID.class),
                rs.getBoolean("must_change_password"));
    }
}
