package ecomm.auth_service.service.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.entity.*;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.*;
import ecomm.auth_service.service.AuditEventService;
import ecomm.auth_service.service.SocialAuthService;
import ecomm.auth_service.utils.HashUtils;
import ecomm.auth_service.utils.JwtUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.client.RestTemplate;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Verifies Google id_token by calling Google's tokeninfo endpoint.
 * This is the simplest, infrastructure-free approach suitable for monolith/small teams.
 * For production at scale, switch to verifying against Google's JWKs endpoint instead.
 *
 * Flow:
 *   1. GET https://oauth2.googleapis.com/tokeninfo?id_token={token}
 *   2. Google returns: sub, email, email_verified, name, picture, aud (client_id)
 *   3. Validate aud == configured google.client-id (prevents token reuse from other apps)
 *   4. Resolve / auto-create user
 *   5. Issue JWT pair + session
 */
@Slf4j
@Service
public class SocialAuthServiceImpl implements SocialAuthService {

    private static final String GOOGLE_TOKEN_INFO_URL = "https://oauth2.googleapis.com/tokeninfo?id_token=";

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final RoleRepository roleRepository;
    private final SessionRepository sessionRepository;
    private final JwtUtils jwtUtils;
    private final AuditEventService auditEventService;
    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    @Value("${app.social.google.client-id:}")
    private String googleClientId;

    @Value("${jwt.expiration-ms:900000}")
    private long jwtExpirationMs;

    @Value("${jwt.refresh-expiration-ms:604800000}")
    private long refreshExpirationMs;

    public SocialAuthServiceImpl(UserRepository userRepository,
                                 UserRoleRepository userRoleRepository,
                                 RolePermissionRepository rolePermissionRepository,
                                 RoleRepository roleRepository,
                                 SessionRepository sessionRepository,
                                 JwtUtils jwtUtils,
                                 AuditEventService auditEventService,
                                 ObjectMapper objectMapper) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.rolePermissionRepository = rolePermissionRepository;
        this.roleRepository = roleRepository;
        this.sessionRepository = sessionRepository;
        this.jwtUtils = jwtUtils;
        this.auditEventService = auditEventService;
        this.restTemplate = new RestTemplate();
        this.objectMapper = objectMapper;
    }

    @Override
    @Transactional
    public TokenResponseDto authenticateWithGoogle(String idToken, String deviceInfo, String ipAddress, String userAgent) {
        // Step 1: Verify token with Google
        GoogleTokenInfo tokenInfo = verifyGoogleToken(idToken);

        // Step 2: Validate audience (must match our app's client ID)
        if (!googleClientId.isBlank() && !googleClientId.equals(tokenInfo.aud())) {
            log.warn("Google token aud mismatch: expected={} actual={}", googleClientId, tokenInfo.aud());
            throw new AuthException(AuthErrorCode.AUTH_016);
        }

        // Step 3: Resolve or auto-create user
        User user = resolveOrCreateUser(tokenInfo);

        // Step 4: Build JWT
        List<UserRole> userRoles = userRoleRepository.findByUser_CustomerId(user.getCustomerId());
        List<String> roleNames = userRoles.stream().map(ur -> ur.getRole().getName()).collect(Collectors.toList());
        Set<String> permissions = new HashSet<>();
        userRoles.forEach(ur -> rolePermissionRepository.findByRole_Id(ur.getRole().getId())
                .forEach(rp -> permissions.add(rp.getPermission().getAction())));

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

        auditEventService.publishUserLoggedIn(
                user.getCustomerId(), user.getCustomerId(), AuthConstants.PROVIDER_GOOGLE, ipAddress, deviceInfo);

        return TokenResponseDto.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .userId(user.getCustomerId())
                .customerId(user.getCustomerId())
                .roles(roleNames)
                .expiresIn(jwtExpirationMs / 1000)
                .build();
    }

    /**
     * Finds an existing user by providerId, or by email (and links the provider),
     * or creates a brand-new user (auto-registered via social, gets B2C_CUSTOMER role).
     */
    private User resolveOrCreateUser(GoogleTokenInfo tokenInfo) {
        // Try by provider + providerId first (fastest — already linked)
        Optional<User> byProvider = userRepository.findByProviderAndProviderId(
                AuthConstants.PROVIDER_GOOGLE, tokenInfo.sub());
        if (byProvider.isPresent()) {
            return byProvider.get();
        }

        // Try by email — link provider to existing password-based account
        Optional<User> byEmail = userRepository.findByEmail(tokenInfo.email());
        if (byEmail.isPresent()) {
            User user = byEmail.get();
            user.setProvider(AuthConstants.PROVIDER_GOOGLE);
            user.setProviderId(tokenInfo.sub());
            user.setEmailVerified(true); // Google guarantees email_verified
            return userRepository.save(user);
        }

        // Auto-register new user via Google — defaults to B2C_CUSTOMER
        String customerId = UUID.randomUUID().toString();
        User newUser = User.builder()
                .customerId(customerId)
                .email(tokenInfo.email())
                .username(tokenInfo.email()) // use email as default username
                .emailVerified(true)          // Google guarantees email_verified
                .provider(AuthConstants.PROVIDER_GOOGLE)
                .providerId(tokenInfo.sub())
                .status(AuthConstants.STATUS_ACTIVE)
                .build();
        newUser = userRepository.save(newUser);

        // Assign B2C_CUSTOMER role by default for social sign-ups
        Role role = roleRepository.findByName("B2C_CUSTOMER")
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));
        UserRole userRole = new UserRole();
        userRole.setId(UUID.randomUUID().toString());
        userRole.setUser(newUser);
        userRole.setRole(role);
        userRole.setScope(AuthConstants.SCOPE_GLOBAL);
        userRoleRepository.save(userRole);

        return newUser;
    }

    /**
     * Calls Google's tokeninfo endpoint to validate the id_token.
     * Returns extracted claims as a record.
     */
    private GoogleTokenInfo verifyGoogleToken(String idToken) {
        try {
            String url = GOOGLE_TOKEN_INFO_URL + idToken;
            String response = restTemplate.getForObject(url, String.class);
            JsonNode node = objectMapper.readTree(response);

            if (node.has("error_description")) {
                log.warn("Google token verification failed: {}", node.get("error_description").asText());
                throw new AuthException(AuthErrorCode.AUTH_016);
            }

            return new GoogleTokenInfo(
                    node.get("sub").asText(),
                    node.get("email").asText(),
                    node.get("aud").asText()
            );
        } catch (AuthException e) {
            throw e;
        } catch (Exception e) {
            log.error("Google token verification error: {}", e.getMessage());
            throw new AuthException(AuthErrorCode.AUTH_016);
        }
    }

    /** Holds verified claims from Google's tokeninfo response. */
    private record GoogleTokenInfo(String sub, String email, String aud) {}
}
