package ecomm.auth_service.controller;

import ecomm.auth_service.dto.request.SocialAuthRequest;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.service.SocialAuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Handles social OAuth authentication.
 * The frontend completes the OAuth flow (Google Sign-In SDK) and sends the
 * resulting id_token here. We verify it server-side with Google.
 *
 * POST /api/v1/auth/social  → verify id_token, issue JWT pair
 */
@Slf4j
@RestController
@RequestMapping("/api/v1/auth/social")
public class SocialAuthController {

    private final SocialAuthService socialAuthService;

    public SocialAuthController(SocialAuthService socialAuthService) {
        this.socialAuthService = socialAuthService;
    }

    @PostMapping
    public ResponseEntity<TokenResponseDto> socialLogin(
            @Valid @RequestBody SocialAuthRequest request,
            @RequestHeader(value = "User-Agent", defaultValue = "Unknown") String userAgent,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();

        // Currently only Google is supported. Apple requires different JWT verification.
        TokenResponseDto response = socialAuthService.authenticateWithGoogle(
                request.getIdToken(), userAgent, ipAddress, userAgent);

        return ResponseEntity.ok(response);
    }
}
