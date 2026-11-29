package co.fumigaplagas.iam.application.usecase;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import co.fumigaplagas.iam.application.port.in.LoginUseCase.InvalidCredentialsException;
import co.fumigaplagas.iam.application.port.in.LoginUseCase.LoginResult;
import co.fumigaplagas.iam.application.port.out.TokenIssuer.IssuedToken;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.iam.domain.model.User;
import co.fumigaplagas.iam.domain.model.UserStatus;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class LoginTest {

    private static final String EMAIL = "roberto.mendoza@fumigaplagas.co";

    private static User user(UserStatus status) {
        return new User(UUID.randomUUID(), EMAIL, "hash:clave", "Roberto Mendoza",
                Role.TECHNICIAN, status, null, UUID.randomUUID(), false);
    }

    private static Login loginWith(User stored) {
        return new Login(
                email -> Optional.ofNullable(stored).filter(u -> u.email().equals(email)),
                (raw, hash) -> hash.equals("hash:" + raw),
                u -> new IssuedToken("token-" + u.role(), 3600));
    }

    @Test
    void usuarioActivoConClaveCorrectaRecibeTokenYRol() {
        LoginResult result = loginWith(user(UserStatus.ACTIVE)).login(EMAIL, "clave");
        assertEquals("token-TECHNICIAN", result.accessToken());
        assertEquals(Role.TECHNICIAN, result.role());
        assertEquals(3600, result.expiresInSeconds());
    }

    @Test
    void normalizaElCorreo() {
        LoginResult result = loginWith(user(UserStatus.ACTIVE)).login("  Roberto.Mendoza@FumigaPlagas.co ", "clave");
        assertEquals("Roberto Mendoza", result.fullName());
    }

    @Test
    void claveIncorrectaFalla() {
        assertThrows(InvalidCredentialsException.class,
                () -> loginWith(user(UserStatus.ACTIVE)).login(EMAIL, "otra"));
    }

    @Test
    void correoInexistenteFallaConElMismoError() {
        assertThrows(InvalidCredentialsException.class,
                () -> loginWith(null).login(EMAIL, "clave"));
    }

    @Test
    void usuarioInvitadoOInactivoNoEntra() {
        assertThrows(InvalidCredentialsException.class,
                () -> loginWith(user(UserStatus.INVITED)).login(EMAIL, "clave"));
        assertThrows(InvalidCredentialsException.class,
                () -> loginWith(user(UserStatus.INACTIVE)).login(EMAIL, "clave"));
    }

    @Test
    void datosVaciosFallan() {
        assertThrows(InvalidCredentialsException.class, () -> loginWith(user(UserStatus.ACTIVE)).login("", "clave"));
        assertThrows(InvalidCredentialsException.class, () -> loginWith(user(UserStatus.ACTIVE)).login(EMAIL, null));
    }

    @Test
    void usuarioClienteSinClienteEsInvalido() {
        assertThrows(IllegalArgumentException.class, () -> new User(UUID.randomUUID(), "c@x.co", "h", "C",
                Role.CUSTOMER, UserStatus.ACTIVE, null, null, false));
    }
}
