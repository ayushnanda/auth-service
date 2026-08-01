package ecomm.auth_service.constant;

/**
 * Enterprise Constants class to hold all static literal strings.
 * Prevents magic strings and improves maintainability.
 */
public class AuthConstants {

    private AuthConstants() {
        // Prevent instantiation
    }

    // --- Response Map Keys ---
    public static final String KEY_EXISTS           = "exists";
    public static final String KEY_MESSAGE          = "message";
    public static final String KEY_USER_ID          = "user_id";
    public static final String KEY_CUSTOMER_ID      = "customer_id";
    public static final String KEY_ASSIGNED_ROLE    = "assigned_role_purpose";
    public static final String KEY_REQUEST_ID       = "request_id";
    public static final String KEY_ALLOWED          = "allowed";
    public static final String KEY_REASON           = "reason";
    public static final String KEY_VALID            = "valid";

    // --- Response Messages ---
    public static final String MSG_REGISTER_SUCCESS         = "User registered successfully";
    public static final String MSG_OTP_SENT                 = "If a matching account was found, an OTP has been sent";
    public static final String MSG_PASSWORD_RESET_SUCCESS   = "Password reset successfully. You can now login.";
    public static final String MSG_LOGOUT_SUCCESS           = "Logged out successfully";
    public static final String MSG_SESSION_REVOKED          = "Session revoked successfully";
    public static final String MSG_ALL_SESSIONS_REVOKED     = "All other sessions have been revoked";

    // --- OTP Purposes ---
    public static final String PURPOSE_RESET_PASSWORD   = "RESET_PASSWORD";
    public static final String PURPOSE_LOGIN            = "LOGIN";
    public static final String PURPOSE_VERIFY_EMAIL     = "VERIFY_EMAIL";
    public static final String PURPOSE_VERIFY_PHONE     = "VERIFY_PHONE";

    // --- User Status ---
    public static final String STATUS_ACTIVE    = "ACTIVE";
    public static final String STATUS_SUSPENDED = "SUSPENDED";
    public static final String STATUS_LOCKED    = "LOCKED";

    // --- Role Scopes ---
    public static final String SCOPE_CUSTOMER   = "CUSTOMER";
    public static final String SCOPE_GLOBAL     = "GLOBAL";

    // --- Role Name Prefixes ---
    public static final String PREFIX_B2B       = "B2B";
    public static final String PREFIX_B2C       = "B2C";

    // --- HTTP Response Codes (as strings for response bodies) ---
    public static final String RESPONSE_CODE_201 = "201";

    // --- JWT Claims ---
    public static final String CLAIM_CUSTOMER_ID    = "customer_id";
    public static final String CLAIM_ROLES          = "roles";
    public static final String CLAIM_PERMISSIONS    = "permissions";
    public static final String CLAIM_TYPE           = "type";
    public static final String JWT_TYPE_ACCESS      = "access";
    public static final String JWT_ISSUER           = "ecom-auth";

    // --- Redis Key Prefixes ---
    public static final String REDIS_KEY_SESSION        = "session:";
    public static final String REDIS_KEY_OTP_RATE       = "otp_rate:";
    public static final String REDIS_KEY_LOGIN_RATE     = "login_rate:";
    public static final String REDIS_KEY_BLACKLIST      = "blacklist:";
    public static final String REDIS_KEY_USER_SESSIONS  = "user_sessions:";

    // --- Caffeine L1 Cache Names ---
    public static final String CACHE_ROLES       = "roles";
    public static final String CACHE_PERMISSIONS = "permissions";

    // --- Kafka Topics ---
    public static final String TOPIC_USER_EVENTS = "user-events";

    // --- Kafka Event Types ---
    public static final String EVENT_USER_REGISTERED  = "UserRegistered";
    public static final String EVENT_USER_LOGGED_IN   = "UserLoggedIn";

    // --- Social Auth Providers ---
    public static final String PROVIDER_GOOGLE = "GOOGLE";
    public static final String PROVIDER_APPLE  = "APPLE";

    // --- Response Messages (additional) ---
    public static final String MSG_EMAIL_VERIFY_SENT    = "Verification OTP sent to your email";
    public static final String MSG_EMAIL_VERIFIED       = "Email verified successfully";
    public static final String MSG_SOCIAL_NEW_USER      = "Social account registered and logged in";
    public static final String MSG_SOCIAL_EXISTING_USER = "Social account linked and logged in";

    // --- Role Names ---
    public static final String ROLE_B2B_ADMIN    = "B2B_ADMIN";
    public static final String ROLE_B2B_CUSTOMER = "B2B_CUSTOMER";
    public static final String ROLE_B2C_ADMIN    = "B2C_ADMIN";
    public static final String ROLE_B2C_CUSTOMER = "B2C_CUSTOMER";

    // --- Permission Actions ---
    public static final String PERM_B2B_READ     = "B2B_READ";
    public static final String PERM_B2B_WRITE    = "B2B_WRITE";
    public static final String PERM_B2C_READ     = "B2C_READ";
    public static final String PERM_B2C_WRITE    = "B2C_WRITE";
    public static final String PERM_MANAGE_USERS = "MANAGE_USERS";
}
