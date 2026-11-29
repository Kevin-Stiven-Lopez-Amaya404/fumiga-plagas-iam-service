package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;
import java.util.List;
import java.util.UUID;

public interface TokenIssuer {
    IssuedToken issue(User user);

    /** RN-IAM-02: un usuario cliente lleva en el token las sedes que puede ver. */
    default IssuedToken issue(User user, List<UUID> siteIds) {
        return issue(user);
    }

    record IssuedToken(String value, long expiresInSeconds) {}
}
