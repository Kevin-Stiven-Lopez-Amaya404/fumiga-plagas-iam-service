package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;
import java.util.Optional;

public interface UserRepository {
    Optional<User> findByEmail(String normalizedEmail);
}
