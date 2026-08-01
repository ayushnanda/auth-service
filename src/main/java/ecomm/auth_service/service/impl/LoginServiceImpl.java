package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.LoginRequest;
import ecomm.auth_service.dto.request.RefreshTokenRequest;
import ecomm.auth_service.dto.response.SessionDto;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.entity.*;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.RolePermissionRepository;
import ecomm.auth_service.repository.SessionRepository;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.repository.UserRoleRepository;
import ecomm.auth_service.service.AuditEventService;
import ecomm.auth_service.service.LoginService;
import ecomm.auth_service.service.RateLimitService;
import ecomm.auth_service.utils.HashUtils;
import ecomm.auth_service.utils.JwtUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class LoginServiceImpl implements LoginService {

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final SessionRepository sessionRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtils jwtUtils;
    private final RateLimitService rateLimitService;
    private final AuditEventService auditEventService;

    @Value("${jwt.refresh-expiration-ms:604800000}")
    private long refreshExpirationMs;

    @Value("${jwt.expiration-ms:900000}")
    private long jwtExpirationMs;

    public LoginServiceImpl(UserRepository userRepository,
                            UserRoleRepository userRoleRepository,
                            RolePermissionRepository rolePermissionRepository,
                            SessionRepository sessionRepository,
                            PasswordEncoder passwordEncoder,
                            JwtUtils jwtUtils,
                            RateLimitService rateLimitService,
                            AuditEventService auditEventService) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.rolePermissionRepository = rolePermissionRepository;
        this.sessionRepository = sessionRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtils = jwtUtils;
        this.rateLimitService = rateLimitService;
        this.auditEventService = auditEventService;
    }

    @Override
    @Transactional
    public TokenResponseDto login(LoginRequest request, String deviceInfo, String ipAddress, String userAgent) {
        rateLimitService.checkLoginRateLimit(ipAddress);

        User user = userRepository.findByEmail(request.getIdentifier())
                .or(() -> userRepository.findByUsername(request.getIdentifier()))
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_005));

        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw new AuthException(AuthErrorCode.AUTH_005);
        }

        ResolvedRolesAndPermissions resolved = resolveRolesAndPermissions(user.getCustomerId());

        String accessToken = jwtUtils.generateAccessToken(
                user.getCustomerId(), user.getCustomerId(),
                resolved.roleNames, resolved.permissions);

        String refreshToken = UUID.randomUUID().toString();
        Session session = buildAndSaveSession(user, refreshToken, deviceInfo, ipAddress, userAgent);

        user.setLastLoginAt(LocalDateTime.now());
        userRepository.save(user);

        // Async audit event — does not block the login response
        auditEventService.publishUserLoggedIn(
                user.getCustomerId(), user.getCustomerId(), "PASSWORD", ipAddress, deviceInfo);

        return buildTokenResponse(accessToken, refreshToken, user, resolved.roleNames);
    }

    @Override
    @Transactional
    public TokenResponseDto refresh(RefreshTokenRequest request, String deviceInfo, String ipAddress, String userAgent) {
        String hash = HashUtils.sha256(request.getRefreshToken());
        Session session = sessionRepository.findByRefreshTokenHash(hash)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_007));

        if (session.isRevoked() || session.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new AuthException(AuthErrorCode.AUTH_007);
        }

        User user = session.getUser();
        ResolvedRolesAndPermissions resolved = resolveRolesAndPermissions(user.getCustomerId());

        String accessToken = jwtUtils.generateAccessToken(
                user.getCustomerId(), user.getCustomerId(),
                resolved.roleNames, resolved.permissions);

        // Rotate refresh token — old one is immediately invalidated
        String newRefreshToken = UUID.randomUUID().toString();
        session.setRefreshTokenHash(HashUtils.sha256(newRefreshToken));
        session.setExpiresAt(LocalDateTime.now().plusSeconds(refreshExpirationMs / 1000));
        session.setIpAddress(ipAddress);
        session.setUserAgent(userAgent);
        session.setDeviceInfo(deviceInfo);
        sessionRepository.save(session);

        return buildTokenResponse(accessToken, newRefreshToken, user, resolved.roleNames);
    }

    @Override
    @Transactional
    public void logout(String sessionId, String customerId) {
        Session session = sessionRepository.findById(sessionId)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_012));

        if (!session.getUser().getCustomerId().equals(customerId)) {
            throw new AuthException(AuthErrorCode.AUTH_011);
        }

        session.setRevoked(true);
        sessionRepository.save(session);
    }

    @Override
    @Transactional
    public void logoutAll(String customerId, String currentSessionId) {
        if (currentSessionId != null && !currentSessionId.isBlank()) {
            sessionRepository.revokeAllExcept(customerId, currentSessionId);
        } else {
            sessionRepository.revokeAllForUser(customerId);
        }
    }

    @Override
    @Transactional(readOnly = true)
    public List<SessionDto> getActiveSessions(String customerId, String currentSessionId) {
        return sessionRepository.findByUser_CustomerIdAndRevokedFalse(customerId).stream()
                .map(s -> SessionDto.builder()
                        .sessionId(s.getId())
                        .deviceInfo(s.getDeviceInfo())
                        .ipAddress(s.getIpAddress())
                        .userAgent(s.getUserAgent())
                        .currentSession(s.getId().equals(currentSessionId))
                        .build())
                .collect(Collectors.toList());
    }

    // ---------- Private helpers ----------

    private ResolvedRolesAndPermissions resolveRolesAndPermissions(String customerId) {
        List<UserRole> userRoles = userRoleRepository.findByUser_CustomerId(customerId);
        List<String> roleNames = new ArrayList<>();
        Set<String> permissions = new HashSet<>();
        for (UserRole ur : userRoles) {
            roleNames.add(ur.getRole().getName());
            rolePermissionRepository.findByRole_Id(ur.getRole().getId())
                    .forEach(rp -> permissions.add(rp.getPermission().getAction()));
        }
        return new ResolvedRolesAndPermissions(roleNames, new ArrayList<>(permissions));
    }

    private Session buildAndSaveSession(User user, String rawRefreshToken,
                                        String deviceInfo, String ipAddress, String userAgent) {
        Session session = Session.builder()
                .id(UUID.randomUUID().toString())
                .user(user)
                .refreshTokenHash(HashUtils.sha256(rawRefreshToken))
                .deviceInfo(deviceInfo)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .expiresAt(LocalDateTime.now().plusSeconds(refreshExpirationMs / 1000))
                .revoked(false)
                .createdAt(LocalDateTime.now())
                .build();
        return sessionRepository.save(session);
    }

    private TokenResponseDto buildTokenResponse(String accessToken, String refreshToken,
                                                User user, List<String> roleNames) {
        return TokenResponseDto.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .userId(user.getCustomerId())
                .customerId(user.getCustomerId())
                .roles(roleNames)
                .expiresIn(jwtExpirationMs / 1000)
                .build();
    }

    /** Internal value holder to avoid repeated DB calls. */
    private record ResolvedRolesAndPermissions(List<String> roleNames, List<String> permissions) {}
}
