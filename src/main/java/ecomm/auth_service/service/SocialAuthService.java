package ecomm.auth_service.service;

import ecomm.auth_service.dto.response.TokenResponseDto;

/**
 * Handles social authentication (Google OAuth2 id_token verification).
 * Strategy:
 *   1. Receive Google id_token from frontend (after Google Sign-In JS flow).
 *   2. Verify token against Google's public key (via HTTPS to googleapis.com).
 *   3. Extract email + sub (providerId) from verified claims.
 *   4. If user exists by providerId → log in (issue JWT + session).
 *   5. If user exists by email → link social provider, log in.
 *   6. If no user → auto-register with emailVerified=true, assign B2C_CUSTOMER role.
 *   7. Return standard TokenResponseDto.
 */
public interface SocialAuthService {
    TokenResponseDto authenticateWithGoogle(String idToken, String deviceInfo, String ipAddress, String userAgent);
}
