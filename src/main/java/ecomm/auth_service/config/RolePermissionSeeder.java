package ecomm.auth_service.config;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.entity.Permission;
import ecomm.auth_service.entity.Role;
import ecomm.auth_service.entity.RolePermission;
import ecomm.auth_service.repository.PermissionRepository;
import ecomm.auth_service.repository.RolePermissionRepository;
import ecomm.auth_service.repository.RoleRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class RolePermissionSeeder implements CommandLineRunner {

    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final RolePermissionRepository rolePermissionRepository;

    public RolePermissionSeeder(RoleRepository roleRepository,
                                PermissionRepository permissionRepository,
                                RolePermissionRepository rolePermissionRepository) {
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.rolePermissionRepository = rolePermissionRepository;
    }

    @Override
    @Transactional
    public void run(String... args) {
        // Define default permissions
        Map<String, String> defaultPermissions = Map.of(
                AuthConstants.PERM_B2B_READ, "Read B2B resources",
                AuthConstants.PERM_B2B_WRITE, "Write B2B resources",
                AuthConstants.PERM_B2C_READ, "Read B2C resources",
                AuthConstants.PERM_B2C_WRITE, "Write B2C resources",
                AuthConstants.PERM_MANAGE_USERS, "Manage users within tenant"
        );

        for (Map.Entry<String, String> entry : defaultPermissions.entrySet()) {
            permissionRepository.findByResourceAndAction("ALL", entry.getKey()).orElseGet(() -> {
                Permission perm = new Permission();
                perm.setId(UUID.randomUUID().toString());
                perm.setResource("ALL");
                perm.setAction(entry.getKey());
                perm.setConditions("{}");
                return permissionRepository.save(perm);
            });
        }

        // Define Roles and their associated permissions
        Map<String, List<String>> rolesConfig = Map.of(
                AuthConstants.ROLE_B2B_ADMIN, List.of(AuthConstants.PERM_B2B_READ, AuthConstants.PERM_B2B_WRITE, AuthConstants.PERM_MANAGE_USERS),
                AuthConstants.ROLE_B2B_CUSTOMER, List.of(AuthConstants.PERM_B2B_READ),
                AuthConstants.ROLE_B2C_ADMIN, List.of(AuthConstants.PERM_B2C_READ, AuthConstants.PERM_B2C_WRITE, AuthConstants.PERM_MANAGE_USERS),
                AuthConstants.ROLE_B2C_CUSTOMER, List.of(AuthConstants.PERM_B2C_READ)
        );

        for (Map.Entry<String, List<String>> roleEntry : rolesConfig.entrySet()) {
            Role role = roleRepository.findByName(roleEntry.getKey()).orElseGet(() -> {
                Role newRole = new Role();
                newRole.setId(UUID.randomUUID().toString());
                newRole.setName(roleEntry.getKey());
                newRole.setDescription("System generated role for " + roleEntry.getKey());
                newRole.setSystem(true);
                return roleRepository.save(newRole);
            });

            for (String permAction : roleEntry.getValue()) {
                Permission perm = permissionRepository.findByResourceAndAction("ALL", permAction).orElseThrow();
                
                RolePermission.RolePermissionId rpId = new RolePermission.RolePermissionId(role.getId(), perm.getId());
                if (!rolePermissionRepository.existsById(rpId)) {
                    RolePermission rp = new RolePermission(role, perm);
                    rolePermissionRepository.save(rp);
                }
            }
        }
    }
}
