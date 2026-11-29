package co.fumigaplagas.iam.domain;

/** Error de negocio del dominio iam. code = codigo estable para la API. */
public class IamException extends RuntimeException {
    public enum Kind { NOT_FOUND, CONFLICT, INVALID }

    private final Kind kind;
    private final String code;

    private IamException(Kind kind, String code, String message) {
        super(message);
        this.kind = kind;
        this.code = code;
    }

    public static IamException notFound(String code, String message) { return new IamException(Kind.NOT_FOUND, code, message); }
    public static IamException conflict(String code, String message) { return new IamException(Kind.CONFLICT, code, message); }
    public static IamException invalid(String code, String message) { return new IamException(Kind.INVALID, code, message); }

    public Kind kind() { return kind; }
    public String code() { return code; }
}
