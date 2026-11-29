package co.fumigaplagas.iam.application.port.out;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Enlaces de un solo uso enviados por correo (RN-IAM-04). Solo se guarda el hash del token, nunca el token. */
public interface AccountLinkStore {
    enum Purpose { INVITE, RESET }

    void create(UUID userId, Purpose purpose, String tokenHash, Instant expiresAt);

    /** El enlace vigente (no usado y sin vencer) con ese hash. */
    Optional<Link> findUsable(String tokenHash, Instant now);

    void markUsed(UUID linkId);

    /** Al pedir un enlace nuevo, los anteriores del mismo tipo dejan de servir. */
    void revokeOpen(UUID userId, Purpose purpose);

    record Link(UUID id, UUID userId, Purpose purpose) {}
}
