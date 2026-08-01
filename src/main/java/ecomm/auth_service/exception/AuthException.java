package ecomm.auth_service.exception;

public class AuthException extends RuntimeException {
    private final AuthErrorCode errorCode;

    public AuthException(AuthErrorCode errorCode) {
        super(errorCode.getMessage());
        this.errorCode = errorCode;
    }

    public AuthException(String message) {
        super(message);
        this.errorCode = null;
    }

    public AuthErrorCode getErrorCode() {
        return errorCode;
    }
}
