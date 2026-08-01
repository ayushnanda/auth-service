package ecomm.auth_service.service;

import java.util.Map;

/**
 * Handles email address verification via OTP.
 * Verification OTP is sent after registration — user calls /verify-email with the OTP.
 */
public interface EmailVerificationService {
    /**
     * Sends an OTP to the registered email for verification.
     * Rate-limited by RateLimitService.
     */
    Map<String, Object> sendVerificationOtp(String email, String ipAddress);

    /**
     * Verifies the OTP and marks the user's email as verified.
     * Returns the request_id that was issued at send time.
     */
    Map<String, String> verifyEmail(String requestId, String otp);
}
