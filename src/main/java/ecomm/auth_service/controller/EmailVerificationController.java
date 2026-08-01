package ecomm.auth_service.controller;

import ecomm.auth_service.service.EmailVerificationService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Handles email address verification.
 *
 * POST /api/v1/auth/email/verify/send   → sends OTP to registered email
 * POST /api/v1/auth/email/verify/confirm → verifies OTP, sets emailVerified=true
 */
@Slf4j
@RestController
@RequestMapping("/api/v1/auth/email")
public class EmailVerificationController {

    private final EmailVerificationService emailVerificationService;

    public EmailVerificationController(EmailVerificationService emailVerificationService) {
        this.emailVerificationService = emailVerificationService;
    }

    @PostMapping("/verify/send")
    public ResponseEntity<Map<String, Object>> sendVerification(
            @RequestParam String email,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();
        return ResponseEntity.ok(emailVerificationService.sendVerificationOtp(email, ipAddress));
    }

    @PostMapping("/verify/confirm")
    public ResponseEntity<Map<String, String>> confirmVerification(
            @RequestParam String requestId,
            @RequestParam String otp) {

        return ResponseEntity.ok(emailVerificationService.verifyEmail(requestId, otp));
    }
}
