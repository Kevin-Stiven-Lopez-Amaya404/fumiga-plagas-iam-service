package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository {
    Optional<User> findByEmail(String normalizedEmail);

    /** Para mostrar el ultimo ingreso en Usuarios y accesos. */
    default void recordLogin(UUID userId) {}

    /** RN-IAM-02: sedes asignadas a un usuario cliente. */
    default List<UUID> sitesOf(UUID userId) {
        return List.of();
    }
}
