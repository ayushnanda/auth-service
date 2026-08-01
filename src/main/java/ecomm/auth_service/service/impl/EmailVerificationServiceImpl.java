package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.entity.OtpRequest;
import ecomm.auth_service.entity.User;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.OtpRequestRepository;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.service.EmailVerificationService;
import ecomm.auth_service.service.RateLimitService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

/**
 * Handles email verification using the same OTP infrastructure as passwordless login.
 * purpose = VERIFY_EMAIL on the otp_requests table.
 */
@Slf4j
@Service
public class EmailVerificationServiceImpl implements EmailVerificationService {

    private final UserRepository userRepository;
    private final OtpRequestRepository otpRequestRepository;
    private final PasswordEncoder passwordEncoder;
    private final RateLimitService rateLimitService;

    @Value("${app.otp.expiry-minutes:5}")
    private int otpExpiryMinutes;

    @Value("${app.otp.max-attempts:3}")
    private int maxAttempts;

    @Value("${app.email.from:no-reply@ecommerce.com}")
    private String fromEmail;

    public EmailVerificationServiceImpl(UserRepository userRepository,
                                        OtpRequestRepository otpRequestRepository,
                                        PasswordEncoder passwordEncoder,
                                        RateLimitService rateLimitService) {
        this.userRepository = userRepository;
        this.otpRequestRepository = otpRequestRepository;
        this.passwordEncoder = passwordEncoder;
        this.rateLimitService = rateLimitService;
    }

    @Override
    @Transactional
    public Map<String, Object> sendVerificationOtp(String email, String ipAddress) {
        rateLimitService.checkOtpRateLimit(email);

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));

        if (user.isEmailVerified()) {
            return Map.of(AuthConstants.KEY_MESSAGE, "Email is already verified");
        }

        String otp = generateOtp();
        String requestId = UUID.randomUUID().toString();

        OtpRequest otpRequest = OtpRequest.builder()
                .id(requestId)
                .identifier(email)
                .otpHash(passwordEncoder.encode(otp))
                .purpose(AuthConstants.PURPOSE_VERIFY_EMAIL)
                .attempts(0)
                .maxAttempts(maxAttempts)
                .expiresAt(LocalDateTime.now().plusMinutes(otpExpiryMinutes))
                .verified(false)
                .build();

        otpRequestRepository.save(otpRequest);

        // In production: send via email gateway. For localhost, log to console.
        log.info("=== Email Verification OTP ===");
        log.info("  From       : {}", fromEmail);
        log.info("  To         : {}", email);
        log.info("  OTP        : {} (localhost only)", otp);
        log.info("  Request ID : {}", requestId);
        log.info("  Expires in : {} minutes", otpExpiryMinutes);

        return Map.of(
                AuthConstants.KEY_REQUEST_ID, requestId,
                "expires_in", otpExpiryMinutes * 60,
                AuthConstants.KEY_MESSAGE, AuthConstants.MSG_EMAIL_VERIFY_SENT
        );
    }

    @Override
    @Transactional
    public Map<String, String> verifyEmail(String requestId, String otp) {
        OtpRequest otpRequest = otpRequestRepository.findById(requestId)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_007));

        if (!AuthConstants.PURPOSE_VERIFY_EMAIL.equals(otpRequest.getPurpose())) {
            throw new AuthException(AuthErrorCode.AUTH_007);
        }
        if (otpRequest.isVerified() || otpRequest.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new AuthException(AuthErrorCode.AUTH_007);
        }
        if (otpRequest.getAttempts() >= otpRequest.getMaxAttempts()) {
            throw new AuthException(AuthErrorCode.AUTH_009);
        }
        if (!passwordEncoder.matches(otp, otpRequest.getOtpHash())) {
            otpRequest.setAttempts(otpRequest.getAttempts() + 1);
            otpRequestRepository.save(otpRequest);
            throw new AuthException(AuthErrorCode.AUTH_007);
        }

        otpRequest.setVerified(true);
        otpRequestRepository.save(otpRequest);

        User user = userRepository.findByEmail(otpRequest.getIdentifier())
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));

        user.setEmailVerified(true);
        userRepository.save(user);

        return Map.of(AuthConstants.KEY_MESSAGE, AuthConstants.MSG_EMAIL_VERIFIED);
    }

    private String generateOtp() {
        SecureRandom random = new SecureRandom();
        return String.format("%06d", 100000 + random.nextInt(900000));
    }
}
