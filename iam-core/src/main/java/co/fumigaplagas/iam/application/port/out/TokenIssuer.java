package co.fumigaplagas.iam.application.port.out;

import co.fumigaplagas.iam.domain.model.User;

public interface TokenIssuer {
    IssuedToken issue(User user);

    record IssuedToken(String value, long expiresInSeconds) {}
}
