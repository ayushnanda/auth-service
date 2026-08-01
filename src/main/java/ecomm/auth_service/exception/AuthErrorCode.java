package ecomm.auth_service.exception;

import lombok.Getter;

@Getter
public enum AuthErrorCode {
    AUTH_001("AUTH-001", "Email already exists"),
    AUTH_002("AUTH-002", "Phone number already exists"),
    AUTH_003("AUTH-003", "Password cannot be one of the last 3 used"),
    AUTH_004("AUTH-004", "Username already exists"),
    AUTH_005("AUTH-005", "Invalid credentials"),
    AUTH_006("AUTH-006", "Account locked due to too many failed attempts"),
    AUTH_007("AUTH-007", "Invalid or expired OTP or token"),
    AUTH_008("AUTH-008", "User not found"),
    AUTH_009("AUTH-009", "Maximum OTP attempts exceeded"),
    AUTH_010("AUTH-010", "Too many requests. Please try again later."),
    AUTH_011("AUTH-011", "Unauthorized: session does not belong to this user"),
    AUTH_012("AUTH-012", "Session not found"),
    AUTH_013("AUTH-013", "Permission denied"),
    AUTH_014("AUTH-014", "Email address has not been verified"),
    AUTH_015("AUTH-015", "Social account already linked to another user"),
    AUTH_016("AUTH-016", "Invalid or unverifiable social token");

    private final String code;
    private final String message;

    AuthErrorCode(String code, String message) {
        this.code = code;
        this.message = message;
    }
}
