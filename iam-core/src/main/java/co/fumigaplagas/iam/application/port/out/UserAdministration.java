package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Persistencia para HU-ADM-002 (usuarios y accesos). */
public interface UserAdministration {
    List<UserRecord> findAll();

    Optional<User> findById(UUID id);

    boolean existsByEmail(String normalizedEmail);

    void insert(User user, List<UUID> siteIds);

    void updateStatus(UUID id, UserStatus status);

    void updatePassword(UUID id, String passwordHash, boolean mustChange);

    void replaceSites(UUID id, List<UUID> siteIds);

    record UserRecord(User user, List<UUID> siteIds, Instant lastLoginAt) {}
}
