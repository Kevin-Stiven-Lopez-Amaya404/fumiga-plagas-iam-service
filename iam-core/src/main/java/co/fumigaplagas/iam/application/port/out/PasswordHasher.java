package co.fumigaplagas.iam.application.port.out;

public interface PasswordHasher {
    boolean matches(String rawPassword, String hash);

    default String hash(String rawPassword) {
        throw new UnsupportedOperationException("Este hasher solo verifica");
    }
}
