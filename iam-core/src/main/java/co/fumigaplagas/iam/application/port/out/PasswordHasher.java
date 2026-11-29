package co.fumigaplagas.iam.application.port.out;

public interface PasswordHasher {
    boolean matches(String rawPassword, String hash);
}
