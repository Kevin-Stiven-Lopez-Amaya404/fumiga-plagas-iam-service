package co.fumigaplagas.iam.application.port.in;

import co.fumigaplagas.iam.domain.model.Role;

/** HU-ADM-001 / HU-TEC-001 / HU-CLI-001: iniciar sesion. */
public interface LoginUseCase {

    LoginResult login(String email, String password);

    /** mustChangePassword: entro con una clave temporal y debe cambiarla antes de seguir (ADR-006). */
    record LoginResult(String accessToken, long expiresInSeconds, Role role, String fullName, boolean mustChangePassword) {}

    /** Mismo error para correo inexistente, clave errada o usuario inactivo: no revela que cuentas existen. */
    final class InvalidCredentialsException extends RuntimeException {
        public InvalidCredentialsException() {
            super("Correo o contrasena incorrectos");
        }
    }
}
