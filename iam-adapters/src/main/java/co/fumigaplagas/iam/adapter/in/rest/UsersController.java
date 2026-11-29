package co.fumigaplagas.iam.adapter.in.rest;

import co.fumigaplagas.iam.application.port.out.UserAdministration.UserRecord;
import co.fumigaplagas.iam.application.usecase.ManageUsers;
import co.fumigaplagas.iam.application.usecase.ManageUsers.CreateCommand;
import co.fumigaplagas.iam.domain.IamException;
import co.fumigaplagas.iam.domain.model.Role;
import co.fumigaplagas.platform.security.AuthUser;
import co.fumigaplagas.platform.web.ErrorEnvelope;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** HU-ADM-002 (usuarios y accesos, solo ADMIN) y cambio de la propia clave (cualquier usuario con sesion). */
@RestController
public class UsersController {
    private final ManageUsers users;
    private final TransactionTemplate tx;

    public UsersController(ManageUsers users, TransactionTemplate tx) {
        this.users = users;
        this.tx = tx;
    }

    public record UserView(UUID id, String email, String fullName, String role, String status, UUID customerId, UUID technicianId,
                           List<UUID> siteIds, boolean mustChangePassword, Instant lastLoginAt) {
        static UserView of(UserRecord r) {
            var u = r.user();
            return new UserView(u.id(), u.email(), u.fullName(), u.role().name(), u.status().name(), u.customerId(), u.technicianId(),
                    r.siteIds(), u.mustChangePassword(), r.lastLoginAt());
        }
    }

    public record CreateRequest(@NotBlank String email, @NotBlank String fullName, @NotNull Role role, UUID customerId,
                                UUID technicianId, List<UUID> siteIds) {}

    /** Sin correo: temporaryPassword. Con correo: emailedTo y link (por si el correo no llega). */
    public record CreatedResponse(UserView user, String temporaryPassword, String emailedTo, String link) {}

    public record ResetResponse(String temporaryPassword, String emailedTo, String link) {}

    public record SitesRequest(@NotNull List<UUID> siteIds) {}

    public record ChangePasswordRequest(@NotBlank String currentPassword, @NotBlank String newPassword) {}

    @GetMapping("/api/v1/users")
    public List<UserView> list() {
        return users.list().stream().map(UserView::of).toList();
    }

    @PostMapping("/api/v1/users")
    public ResponseEntity<CreatedResponse> create(@Valid @RequestBody CreateRequest r) {
        var created = tx.execute(s -> users.create(new CreateCommand(r.email(), r.fullName(), r.role(), r.customerId(), r.technicianId(), r.siteIds())));
        return ResponseEntity.status(HttpStatus.CREATED).body(new CreatedResponse(UserView.of(created.user()), created.temporaryPassword(),
                created.emailedTo(), created.link()));
    }

    @PostMapping("/api/v1/users/{id}/activate")
    public ResponseEntity<Void> activate(@PathVariable UUID id, @AuthenticationPrincipal AuthUser me) {
        tx.executeWithoutResult(s -> users.setActive(id, true, me.userId()));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/api/v1/users/{id}/deactivate")
    public ResponseEntity<Void> deactivate(@PathVariable UUID id, @AuthenticationPrincipal AuthUser me) {
        tx.executeWithoutResult(s -> users.setActive(id, false, me.userId()));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/api/v1/users/{id}/reset-password")
    public ResetResponse resetPassword(@PathVariable UUID id) {
        var r = tx.execute(s -> users.resetPassword(id));
        return new ResetResponse(r.temporaryPassword(), r.emailedTo(), r.link());
    }

    @PutMapping("/api/v1/users/{id}/sites")
    public ResponseEntity<Void> sites(@PathVariable UUID id, @Valid @RequestBody SitesRequest r) {
        tx.executeWithoutResult(s -> users.setSites(id, r.siteIds()));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/api/v1/auth/change-password")
    public ResponseEntity<Void> changePassword(@AuthenticationPrincipal AuthUser me, @Valid @RequestBody ChangePasswordRequest r) {
        tx.executeWithoutResult(s -> users.changePassword(me.userId(), r.currentPassword(), r.newPassword()));
        return ResponseEntity.noContent().build();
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
