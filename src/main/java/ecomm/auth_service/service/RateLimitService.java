package ecomm.auth_service.service;

/**
 * Handles Redis-backed rate limiting for OTP requests and login attempts.
 * Uses an increment + TTL sliding window strategy.
 */
public interface RateLimitService {
    /**
     * Checks if OTP requests for a given identifier (email/phone) are within the allowed limit.
     * Throws RateLimitException if the limit is exceeded.
     */
    void checkOtpRateLimit(String identifier);

    /**
     * Checks if login attempts from a given IP are within the allowed limit.
     * Throws RateLimitException if the limit is exceeded.
     */
    void checkLoginRateLimit(String ipAddress);
}
