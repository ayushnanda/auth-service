package ecomm.auth_service.controller;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.PermissionCheckRequest;
import ecomm.auth_service.dto.response.PermissionCheckResponse;
import ecomm.auth_service.dto.response.UserContextResponse;
import ecomm.auth_service.service.PermissionService;
import ecomm.auth_service.utils.JwtUtils;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Internal-only endpoints for microservice-to-microservice auth.
 * In production: these should be secured via mTLS or an internal network policy.
 * NOT exposed via public API Gateway routes.
 *
 * POST /internal/auth/validate         — validates a JWT and returns user context
 * POST /internal/auth/check-permission — ABAC/RBAC permission check via L1 cache
 */
@RestController
@RequestMapping("/internal/auth")
public class InternalAuthController {

    private final JwtUtils jwtUtils;
    private final PermissionService permissionService;

    public InternalAuthController(JwtUtils jwtUtils, PermissionService permissionService) {
        this.jwtUtils = jwtUtils;
        this.permissionService = permissionService;
    }

    /**
     * Validates a bearer token and returns full user context.
     * Performance target: <5ms (Redis session + cached permissions via Caffeine).
     */
    @PostMapping("/validate")
    public ResponseEntity<Map<String, Object>> validate(
            @RequestHeader("Authorization") String authHeader) {

        String token = authHeader.replace("Bearer ", "");
        boolean valid = jwtUtils.validateJwtToken(token);

        if (!valid) {
            return ResponseEntity.ok(Map.of(
                    AuthConstants.KEY_VALID, false,
                    AuthConstants.KEY_REASON, "Token is invalid or expired"
            ));
        }

        String userId = jwtUtils.getUserIdFromToken(token);
        UserContextResponse context = permissionService.getUserContext(userId);

        return ResponseEntity.ok(Map.of(
                AuthConstants.KEY_VALID, true,
                "user_context", Map.of(
                        AuthConstants.KEY_USER_ID, context.getUserId(),
                        AuthConstants.KEY_CUSTOMER_ID, context.getCustomerId(),
                        AuthConstants.CLAIM_ROLES, context.getRoles(),
                        AuthConstants.CLAIM_PERMISSIONS, context.getPermissions()
                )
        ));
    }

    /**
     * Evaluates if a user is allowed to perform an action on a resource.
     * Backed by L1 Caffeine cache — target: <1ms for cache hits.
     */
    @PostMapping("/check-permission")
    public ResponseEntity<PermissionCheckResponse> checkPermission(
            @Valid @RequestBody PermissionCheckRequest request) {

        PermissionCheckResponse response = permissionService.checkPermission(
                request.getUserId(), request.getResource(), request.getAction());

        return ResponseEntity.ok(response);
    }
}
