package co.fumigaplagas.iam.domain.model;

import java.util.UUID;

/** Usuario del sistema (RN-IAM-01: un solo rol). Entidad pura, sin framework. */
public record User(
        UUID id,
        String email,
        String passwordHash,
        String fullName,
        Role role,
        UserStatus status,
        UUID customerId,
        UUID technicianId,
        boolean mustChangePassword) {

    public User {
        if (role == Role.CUSTOMER && customerId == null) {
            throw new IllegalArgumentException("RN-IAM-02: un usuario cliente debe pertenecer a un cliente");
        }
    }

    /** Solo un usuario activo inicia sesion (los invitados primero aceptan la invitacion, RN-IAM-04). */
    public boolean canLogIn() {
        return status == UserStatus.ACTIVE && passwordHash != null;
    }
}
