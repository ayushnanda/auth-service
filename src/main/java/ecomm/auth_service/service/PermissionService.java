package ecomm.auth_service.service;

import ecomm.auth_service.dto.response.PermissionCheckResponse;
import ecomm.auth_service.dto.response.UserContextResponse;

/**
 * Service for resolving user permissions.
 * checkPermission() is backed by L1 Caffeine cache for <1ms internal lookups.
 */
public interface PermissionService {

    /**
     * Checks if a given user has a specific permission on a resource.
     * Used by the internal microservice endpoint for ABAC/RBAC enforcement.
     * Backed by L1 Caffeine cache.
     */
    PermissionCheckResponse checkPermission(String userId, String resource, String action);

    /**
     * Resolves the full user context (roles + flat permissions) for a given user.
     * Used by the /me endpoint.
     */
    UserContextResponse getUserContext(String userId);
}
