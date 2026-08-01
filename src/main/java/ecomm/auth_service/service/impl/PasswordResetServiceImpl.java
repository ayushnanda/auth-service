package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.ForgotPasswordRequest;
import ecomm.auth_service.dto.request.ResetPasswordRequest;
import ecomm.auth_service.entity.OtpRequest;
import ecomm.auth_service.entity.User;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.OtpRequestRepository;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.service.PasswordResetService;
import ecomm.auth_service.service.RegistrationService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@Service
public class PasswordResetServiceImpl implements PasswordResetService {

    private final UserRepository userRepository;
    private final OtpRequestRepository otpRequestRepository;
    private final RegistrationService registrationService;
    private final PasswordEncoder passwordEncoder;
    
    @Value("${app.email.from:no-reply@ecommerce.com}")
    private String fromEmail;

    @Value("${app.otp.max-attempts:3}")
    private int maxOtpAttempts;

    @Value("${app.otp.expiry-minutes:15}")
    private int otpExpiryMinutes;

    @Value("${app.frontend.url:http://localhost:3000}")
    private String frontendUrl;

    public PasswordResetServiceImpl(UserRepository userRepository,
                                    OtpRequestRepository otpRequestRepository,
                                    RegistrationService registrationService,
                                    PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.otpRequestRepository = otpRequestRepository;
        this.registrationService = registrationService;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public Map<String, String> requestPasswordReset(ForgotPasswordRequest request) {
        String identifier = request.getIdentifier();
        Optional<User> userOpt = userRepository.findByEmail(identifier);
        
        if (userOpt.isEmpty()) {
            userOpt = userRepository.findByPhone(identifier);
        }

        if (userOpt.isPresent()) {
            User user = userOpt.get();
            String otp = generateOtp();
            String otpHash = passwordEncoder.encode(otp);

            OtpRequest otpRequest = OtpRequest.builder()
                    .id(UUID.randomUUID().toString())
                    .identifier(identifier)
                    .otpHash(otpHash)
                    .purpose(AuthConstants.PURPOSE_RESET_PASSWORD)
                    .attempts(0)
                    .maxAttempts(maxOtpAttempts)
                    .expiresAt(LocalDateTime.now().plusMinutes(otpExpiryMinutes))
                    .verified(false)
                    .build();

            otpRequestRepository.save(otpRequest);

            sendOtpNotification(user, otp);
        } else {
            // Log for security auditing but don't reveal existence
            log.info("Password reset requested for non-existent identifier: {}", identifier);
        }

        return Map.of(AuthConstants.KEY_MESSAGE, AuthConstants.MSG_OTP_SENT);
    }

    @Override
    @Transactional
    public Map<String, String> resetPassword(ResetPasswordRequest request) {
        String identifier = request.getIdentifier();
        Optional<OtpRequest> otpRequestOpt = otpRequestRepository.findTopByIdentifierAndPurposeOrderByCreatedAtDesc(
                identifier, AuthConstants.PURPOSE_RESET_PASSWORD);

        if (otpRequestOpt.isEmpty()) {
            throw new AuthException(ecomm.auth_service.exception.AuthErrorCode.AUTH_007);
        }

        OtpRequest otpRequest = otpRequestOpt.get();

        if (otpRequest.isVerified() || otpRequest.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new AuthException(ecomm.auth_service.exception.AuthErrorCode.AUTH_007);
        }

        if (otpRequest.getAttempts() >= otpRequest.getMaxAttempts()) {
            throw new AuthException(ecomm.auth_service.exception.AuthErrorCode.AUTH_009);
        }

        if (!passwordEncoder.matches(request.getOtp(), otpRequest.getOtpHash())) {
            otpRequest.setAttempts(otpRequest.getAttempts() + 1);
            otpRequestRepository.save(otpRequest);
            throw new AuthException(ecomm.auth_service.exception.AuthErrorCode.AUTH_007);
        }

        // Mark OTP as verified
        otpRequest.setVerified(true);
        otpRequestRepository.save(otpRequest);

        Optional<User> userOpt = userRepository.findByEmail(identifier);
        if (userOpt.isEmpty()) {
            userOpt = userRepository.findByPhone(identifier);
        }

        if (userOpt.isPresent()) {
            User user = userOpt.get();
            registrationService.updatePassword(user.getCustomerId(), request.getNewPassword());
            return Map.of(AuthConstants.KEY_MESSAGE, AuthConstants.MSG_PASSWORD_RESET_SUCCESS);
        } else {
            throw new AuthException(ecomm.auth_service.exception.AuthErrorCode.AUTH_008);
        }
    }

    private String generateOtp() {
        SecureRandom random = new SecureRandom();
        int otp = 100000 + random.nextInt(900000);
        return String.valueOf(otp);
    }

    private void sendOtpNotification(User user, String otp) {
        String resetLink = frontendUrl + "/reset-password?identifier=" + user.getEmail() + "&otp=" + otp;
        
        log.info("==================================================");
        log.info("Sending Password Reset Email");
        log.info("From: {}", fromEmail);
        log.info("To: {}", user.getEmail());
        log.info("Subject: Your Password Reset Link/OTP");
        log.info("Body: Your OTP is: {}. You can also use this link to reset your password: {}", otp, resetLink);
        log.info("==================================================");

        if (user.getPhone() != null && !user.getPhone().isEmpty()) {
            log.info("==================================================");
            log.info("Sending Password Reset SMS");
            log.info("To Phone: {}", user.getPhone());
            log.info("Body: Your Ecommerce Password Reset OTP is: {}", otp);
            log.info("==================================================");
        }
    }
}
