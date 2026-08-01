package ecomm.auth_service.service;

import ecomm.auth_service.dto.request.OtpRequestDto;
import ecomm.auth_service.dto.request.OtpVerifyDto;
import ecomm.auth_service.dto.response.TokenResponseDto;

import java.util.Map;

/**
 * Handles the full passwordless OTP-based login flow.
 */
public interface OtpService {
    /**
     * Generates an OTP for the given identifier and purpose, stores the hash,
     * and dispatches it via SMS or Email. Rate-limited by Redis.
     * Returns a request_id that the client uses in the verify step.
     */
    Map<String, Object> requestOtp(OtpRequestDto request, String ipAddress);

    /**
     * Verifies the OTP against the stored hash. On success for LOGIN purpose,
     * issues a full JWT access + refresh token pair. Creates session.
     */
    TokenResponseDto verifyOtp(OtpVerifyDto request, String deviceInfo, String ipAddress, String userAgent);
}
