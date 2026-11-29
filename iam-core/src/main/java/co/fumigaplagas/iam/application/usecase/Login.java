package co.fumigaplagas.iam.application.usecase;

import co.fumigaplagas.iam.application.port.in.LoginUseCase;
import co.fumigaplagas.iam.application.port.out.PasswordHasher;
import co.fumigaplagas.iam.application.port.out.TokenIssuer;
import co.fumigaplagas.iam.application.port.out.UserRepository;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import java.util.Locale;

public final class Login implements LoginUseCase {
    private final UserRepository users;
    private final PasswordHasher hasher;
    private final TokenIssuer tokens;

    public Login(UserRepository users, PasswordHasher hasher, TokenIssuer tokens) {
        this.users = users;
        this.hasher = hasher;
        this.tokens = tokens;
    }

    @Override
    public LoginResult login(String email, String password) {
        if (email == null || password == null || email.isBlank() || password.isEmpty()) {
            throw new InvalidCredentialsException();
        }
        User user = users.findByEmail(email.trim().toLowerCase(Locale.ROOT))
                .filter(User::canLogIn)
                .filter(u -> hasher.matches(password, u.passwordHash()))
                .orElseThrow(InvalidCredentialsException::new);
        TokenIssuer.IssuedToken token = user.role() == Role.CUSTOMER ? tokens.issue(user, users.sitesOf(user.id())) : tokens.issue(user);
        users.recordLogin(user.id());
        return new LoginResult(token.value(), token.expiresInSeconds(), user.role(), user.fullName(), user.mustChangePassword());
    }
}
