package co.fumigaplagas.iam.adapter.in.rest;

import co.fumigaplagas.iam.application.usecase.AccountLinks;
import co.fumigaplagas.iam.application.usecase.AccountLinks.LinkInfo;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.platform.web.ErrorEnvelope;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Rutas PUBLICAS de la cuenta (RN-IAM-04, HU-IAM-001): olvide mi clave y completar con el enlace del correo.
 * Si el correo esta apagado (fumiga.mail.enabled=false) responden 404.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AccountController {
    private final ObjectProvider<AccountLinks> links;
    private final TransactionTemplate tx;

    public AccountController(ObjectProvider<AccountLinks> links, TransactionTemplate tx) {
        this.links = links;
        this.tx = tx;
    }

    public record ForgotRequest(@NotBlank String email) {}

    public record CompleteRequest(@NotBlank String newPassword) {}

    /** Siempre 204: no revela si el correo existe. */
    @PostMapping("/forgot-password")
    public ResponseEntity<Void> forgot(@Valid @RequestBody ForgotRequest r) {
        tx.executeWithoutResult(s -> enabled().requestReset(r.email()));
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/links/{token}")
    public LinkInfo link(@PathVariable String token) {
        return enabled().describe(token);
    }

    @PostMapping("/links/{token}")
    public ResponseEntity<Void> complete(@PathVariable String token, @Valid @RequestBody CompleteRequest r) {
        tx.executeWithoutResult(s -> enabled().complete(token, r.newPassword()));
        return ResponseEntity.noContent().build();
    }

    private AccountLinks enabled() {
        AccountLinks l = links.getIfAvailable();
        if (l == null) throw IamException.notFound("IAM_MAIL_DISABLED", "El correo no esta configurado: pide la clave al administrador");
        return l;
    }

    @ExceptionHandler(IamException.class)
    ResponseEntity<ErrorEnvelope> domainError(IamException e) {
        HttpStatus status = switch (e.kind()) {
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CONFLICT -> HttpStatus.CONFLICT;
            case INVALID -> HttpStatus.UNPROCESSABLE_ENTITY;
        };
        return ResponseEntity.status(status).body(ErrorEnvelope.of(e.code(), e.getMessage()));
    }
}
