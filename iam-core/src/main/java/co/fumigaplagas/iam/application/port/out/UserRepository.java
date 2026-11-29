package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository {
    Optional<User> findByEmail(String normalizedEmail);

    /** Para mostrar el ultimo ingreso en Usuarios y accesos. */
    default void recordLogin(UUID userId) {}
}
