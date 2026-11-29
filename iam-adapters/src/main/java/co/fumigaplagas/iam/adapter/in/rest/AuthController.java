package co.fumigaplagas.iam.adapter.in.rest;

import co.fumigaplagas.iam.application.port.in.LoginUseCase;
import co.fumigaplagas.iam.application.port.in.LoginUseCase.InvalidCredentialsException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Contrato: fumiga-plagas-contracts/openapi/iam.yaml (POST /api/v1/auth/login). */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final LoginUseCase login;

    public AuthController(LoginUseCase login) {
        this.login = login;
    }

    public record LoginRequest(@NotBlank @Email String email, @NotBlank String password) {}

    public record LoginResponse(String accessToken, String tokenType, long expiresIn, String role, String fullName,
                                boolean mustChangePassword) {}

    public record ErrorEnvelope(String code, String message, List<String> details) {}

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        var result = login.login(request.email(), request.password());
        return new LoginResponse(result.accessToken(), "Bearer", result.expiresInSeconds(),
                result.role().name(), result.fullName(), result.mustChangePassword());
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    ResponseEntity<ErrorEnvelope> invalidCredentials(InvalidCredentialsException e) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorEnvelope("IAM_INVALID_CREDENTIALS", e.getMessage(), List.of()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<ErrorEnvelope> invalidRequest(MethodArgumentNotValidException e) {
        var details = e.getBindingResult().getFieldErrors().stream()
                .map(f -> f.getField() + ": " + f.getDefaultMessage()).toList();
        return ResponseEntity.badRequest()
                .body(new ErrorEnvelope("VALIDATION_ERROR", "Datos de entrada invalidos", details));
    }
}
