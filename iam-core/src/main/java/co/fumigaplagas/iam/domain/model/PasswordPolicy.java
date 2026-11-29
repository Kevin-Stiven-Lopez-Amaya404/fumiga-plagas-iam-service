package co.fumigaplagas.iam.domain.model;

import co.fumigaplagas.iam.domain.IamException;

/** RN-IAM-05: minimo 10 caracteres, con al menos una letra y un numero. */
public final class PasswordPolicy {
    public static final int MIN_LENGTH = 10;

    private PasswordPolicy() {}

    public static void check(String password) {
        if (password == null || password.length() < MIN_LENGTH
                || password.chars().noneMatch(Character::isLetter) || password.chars().noneMatch(Character::isDigit)) {
            throw IamException.invalid("IAM_WEAK_PASSWORD",
                    "La clave debe tener al menos " + MIN_LENGTH + " caracteres, con letras y numeros");
        }
    }
}
