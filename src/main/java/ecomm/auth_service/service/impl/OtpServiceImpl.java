package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.OtpRequestDto;
import ecomm.auth_service.dto.request.OtpVerifyDto;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.entity.*;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.*;
import ecomm.auth_service.service.OtpService;
import ecomm.auth_service.service.RateLimitService;
import ecomm.auth_service.utils.HashUtils;
import ecomm.auth_service.utils.JwtUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Manages the passwordless OTP login flow.
 * requestOtp() → stores bcrypt hash of OTP → dispatches (logged in dev mode).
 * verifyOtp()  → constant-time compare → issues JWT pair on success.
 */
@Slf4j
@Service
public class OtpServiceImpl implements OtpService {

    private final UserRepository userRepository;
    private final OtpRequestRepository otpRequestRepository;
    private final UserRoleRepository userRoleRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final SessionRepository sessionRepository;
    private final PasswordEncoder passwordEncoder;
    private final RateLimitService rateLimitService;
    private final JwtUtils jwtUtils;

    @Value("${app.otp.expiry-minutes:5}")
    private int otpExpiryMinutes;

    @Value("${app.otp.max-attempts:3}")
    private int maxAttempts;

    @Value("${jwt.refresh-expiration-ms:604800000}")
    private long refreshExpirationMs;

    @Value("${jwt.expiration-ms:900000}")
    private long jwtExpirationMs;

    public OtpServiceImpl(UserRepository userRepository,
                          OtpRequestRepository otpRequestRepository,
                          UserRoleRepository userRoleRepository,
                          RolePermissionRepository rolePermissionRepository,
                          SessionRepository sessionRepository,
                          PasswordEncoder passwordEncoder,
                          RateLimitService rateLimitService,
                          JwtUtils jwtUtils) {
        this.userRepository = userRepository;
        this.otpRequestRepository = otpRequestRepository;
        this.userRoleRepository = userRoleRepository;
        this.rolePermissionRepository = rolePermissionRepository;
        this.sessionRepository = sessionRepository;
        this.passwordEncoder = passwordEncoder;
        this.rateLimitService = rateLimitService;
        this.jwtUtils = jwtUtils;
    }

    @Override
    @Transactional
    public Map<String, Object> requestOtp(OtpRequestDto request, String ipAddress) {
        rateLimitService.checkOtpRateLimit(request.getIdentifier());

        String otp = generateSecureOtp();
        String otpHash = passwordEncoder.encode(otp);
        String requestId = UUID.randomUUID().toString();

        OtpRequest otpEntity = OtpRequest.builder()
                .id(requestId)
                .identifier(request.getIdentifier())
                .otpHash(otpHash)
                .purpose(request.getPurpose())
                .attempts(0)
                .maxAttempts(maxAttempts)
                .expiresAt(LocalDateTime.now().plusMinutes(otpExpiryMinutes))
                .verified(false)
                .build();

        otpRequestRepository.save(otpEntity);

        // In production: dispatch to SMS or Email gateway. For localhost, log it.
        log.info("=== OTP Dispatch [{}] ===", request.getPurpose());
        log.info("  Identifier : {}", request.getIdentifier());
        log.info("  OTP        : {} (visible in localhost only)", otp);
        log.info("  Request ID : {}", requestId);
        log.info("  Expires in : {} minutes", otpExpiryMinutes);

        return Map.of(
                AuthConstants.KEY_REQUEST_ID, requestId,
                "expires_in", otpExpiryMinutes * 60
        );
    }

    @Override
    @Transactional
    public TokenResponseDto verifyOtp(OtpVerifyDto request, String deviceInfo, String ipAddress, String userAgent) {
        OtpRequest otpRequest = otpRequestRepository.findById(request.getRequestId())
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_007));

        validateOtpRequest(otpRequest, request.getOtp());

        // Mark OTP as consumed
        otpRequest.setVerified(true);
        otpRequestRepository.save(otpRequest);

        // Resolve user by identifier
        User user = userRepository.findByEmail(otpRequest.getIdentifier())
                .or(() -> userRepository.findByPhone(otpRequest.getIdentifier()))
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));

        // Fetch roles and permissions
        List<UserRole> userRoles = userRoleRepository.findByUser_CustomerId(user.getCustomerId());
        List<String> roleNames = new ArrayList<>();
        Set<String> permissions = new HashSet<>();
        for (UserRole ur : userRoles) {
            roleNames.add(ur.getRole().getName());
            rolePermissionRepository.findByRole_Id(ur.getRole().getId())
                    .forEach(rp -> permissions.add(rp.getPermission().getAction()));
        }

        String accessToken = jwtUtils.generateAccessToken(
                user.getCustomerId(), user.getCustomerId(), roleNames, new ArrayList<>(permissions));
        String refreshToken = UUID.randomUUID().toString();

        Session session = Session.builder()
                .id(UUID.randomUUID().toString())
                .user(user)
                .refreshTokenHash(HashUtils.sha256(refreshToken))
                .deviceInfo(deviceInfo)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .expiresAt(LocalDateTime.now().plusSeconds(refreshExpirationMs / 1000))
                .revoked(false)
                .createdAt(LocalDateTime.now())
                .build();
        sessionRepository.save(session);

        user.setLastLoginAt(LocalDateTime.now());
        userRepository.save(user);

        return TokenResponseDto.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .userId(user.getCustomerId())
                .customerId(user.getCustomerId())
                .roles(roleNames)
                .expiresIn(jwtExpirationMs / 1000)
                .build();
    }

    private void validateOtpRequest(OtpRequest otpRequest, String rawOtp) {
        if (otpRequest.isVerified()) {
            throw new AuthException(AuthErrorCode.AUTH_007);
        }
        if (otpRequest.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new AuthException(AuthErrorCode.AUTH_007);
        }
        if (otpRequest.getAttempts() >= otpRequest.getMaxAttempts()) {
            throw new AuthException(AuthErrorCode.AUTH_009);
        }
        if (!passwordEncoder.matches(rawOtp, otpRequest.getOtpHash())) {
            otpRequest.setAttempts(otpRequest.getAttempts() + 1);
            otpRequestRepository.save(otpRequest);
            throw new AuthException(AuthErrorCode.AUTH_007);
        }
    }

    private String generateSecureOtp() {
        SecureRandom random = new SecureRandom();
        return String.format("%06d", 100000 + random.nextInt(900000));
    }
}
