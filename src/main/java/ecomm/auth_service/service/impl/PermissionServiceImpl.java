package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.response.PermissionCheckResponse;
import ecomm.auth_service.dto.response.UserContextResponse;
import ecomm.auth_service.entity.RolePermission;
import ecomm.auth_service.entity.UserRole;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.RolePermissionRepository;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.repository.UserRoleRepository;
import ecomm.auth_service.service.PermissionService;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Permission resolution service backed by Caffeine L1 cache.
 * checkPermission() hits the cache first; on miss it queries DB and repopulates.
 * Cache TTL is configured in CacheConfig (15 minutes for permissions).
 */
@Service
public class PermissionServiceImpl implements PermissionService {

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final RolePermissionRepository rolePermissionRepository;

    public PermissionServiceImpl(UserRepository userRepository,
                                 UserRoleRepository userRoleRepository,
                                 RolePermissionRepository rolePermissionRepository) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.rolePermissionRepository = rolePermissionRepository;
    }

    /**
     * Checks if the user has the specific permission.
     * The resolved permissions Set is cached in L1 Caffeine (cache: "permissions", key: userId).
     */
    @Override
    public PermissionCheckResponse checkPermission(String userId, String resource, String action) {
        Set<String> userPermissions = resolvePermissions(userId);
        // Permissions are stored as "ACTION" — resource-level check can be added as ABAC conditions
        boolean allowed = userPermissions.contains(action);
        return PermissionCheckResponse.builder()
                .allowed(allowed)
                .reason(allowed ? "Permission granted" : AuthErrorCode.AUTH_013.getMessage())
                .build();
    }

    @Override
    public UserContextResponse getUserContext(String userId) {
        var user = userRepository.findById(userId)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));

        List<UserRole> userRoles = userRoleRepository.findByUser_CustomerId(userId);
        List<String> roleNames = userRoles.stream()
                .map(ur -> ur.getRole().getName())
                .collect(Collectors.toList());

        Set<String> permissions = resolvePermissions(userId);

        return UserContextResponse.builder()
                .userId(user.getCustomerId())
                .customerId(user.getCustomerId())
                .email(user.getEmail())
                .phone(user.getPhone())
                .roles(roleNames)
                .permissions(new ArrayList<>(permissions))
                .build();
    }

    /**
     * Resolves the flat set of all permission actions for a user.
     * Cached in L1 Caffeine for 15 minutes (see CacheConfig).
     * This is the critical hot-path for internal service permission checks.
     */
    @Cacheable(cacheManager = "l1CacheManager", value = AuthConstants.CACHE_PERMISSIONS, key = "#userId")
    public Set<String> resolvePermissions(String userId) {
        List<UserRole> userRoles = userRoleRepository.findByUser_CustomerId(userId);
        Set<String> permissions = new HashSet<>();
        for (UserRole ur : userRoles) {
            List<RolePermission> rolePermissions = rolePermissionRepository.findByRole_Id(ur.getRole().getId());
            for (RolePermission rp : rolePermissions) {
                permissions.add(rp.getPermission().getAction());
            }
        }
        return permissions;
    }
}
