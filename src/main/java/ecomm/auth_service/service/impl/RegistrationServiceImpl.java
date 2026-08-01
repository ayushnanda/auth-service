package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.CredentialRequest;
import ecomm.auth_service.dto.response.CredentialResponse;
import ecomm.auth_service.entity.PasswordHistory;
import ecomm.auth_service.entity.Role;
import ecomm.auth_service.entity.User;
import ecomm.auth_service.entity.UserRole;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.repository.PasswordHistoryRepository;
import ecomm.auth_service.repository.RoleRepository;
import ecomm.auth_service.repository.UserRoleRepository;
import ecomm.auth_service.service.RegistrationService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class RegistrationServiceImpl implements RegistrationService {

    private final UserRepository userRepository;
    private final PasswordHistoryRepository passwordHistoryRepository;
    private final RoleRepository roleRepository;
    private final UserRoleRepository userRoleRepository;
    private final PasswordEncoder passwordEncoder;

    public RegistrationServiceImpl(UserRepository userRepository, 
                               PasswordHistoryRepository passwordHistoryRepository,
                               RoleRepository roleRepository,
                               UserRoleRepository userRoleRepository,
                               PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordHistoryRepository = passwordHistoryRepository;
        this.roleRepository = roleRepository;
        this.userRoleRepository = userRoleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public CredentialResponse registerUser(CredentialRequest request) {
        String hashedPassword = passwordEncoder.encode(request.getPassword());
        
        String generatedId = UUID.randomUUID().toString();

        User user = User.builder()
                .customerId(generatedId)
                .email(request.getEmail())
                .username(request.getUsername())
                .phone(request.getPhone())
                .customerType(request.getPurpose()) // MAPPED from purpose
                .passwordHash(hashedPassword)
                .status(AuthConstants.STATUS_ACTIVE)
                .build();
        user = userRepository.save(user);

        PasswordHistory history = PasswordHistory.builder()
                .id(UUID.randomUUID().toString())
                .userId(user.getCustomerId()) // Fixed mapping
                .passwordHash(hashedPassword)
                .build();
        passwordHistoryRepository.save(history);

        // Map the Role based on the 'purpose' field (B2B vs B2C)
        String roleName = request.getPurpose().toUpperCase(); // e.g. "B2B_ADMIN", "B2C_CUSTOMER"
        Role role = roleRepository.findByName(roleName).orElseGet(() -> {
            Role newRole = new Role();
            newRole.setId(UUID.randomUUID().toString());
            newRole.setName(roleName);
            return roleRepository.save(newRole);
        });

        UserRole userRole = new UserRole();
        userRole.setId(UUID.randomUUID().toString());
        userRole.setUser(user);
        userRole.setRole(role);
        userRole.setScope(request.getPurpose().startsWith(AuthConstants.PREFIX_B2B) ? AuthConstants.SCOPE_CUSTOMER : AuthConstants.SCOPE_GLOBAL);
        userRole.setScopeId(user.getCustomerId());
        userRoleRepository.save(userRole);

        return ecomm.auth_service.dto.response.CredentialResponse.builder()
                .email(user.getEmail())
                .response(AuthConstants.MSG_REGISTER_SUCCESS)
                .status_code(AuthConstants.RESPONSE_CODE_201)
                .customer_id(user.getCustomerId())
                .build();
    }

    @Override
    @Transactional
    public void updatePassword(String userId, String newPassword) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AuthException(AuthErrorCode.AUTH_008));

        List<PasswordHistory> lastPasswords = passwordHistoryRepository.findTop3ByUserIdOrderByCreatedAtDesc(userId);
        for (PasswordHistory ph : lastPasswords) {
            if (passwordEncoder.matches(newPassword, ph.getPasswordHash())) {
                throw new AuthException(AuthErrorCode.AUTH_003); 
            }
        }

        String hashedPassword = passwordEncoder.encode(newPassword);
        user.setPasswordHash(hashedPassword);
        userRepository.save(user);

        PasswordHistory history = PasswordHistory.builder()
                .id(UUID.randomUUID().toString())
                .userId(user.getCustomerId())
                .passwordHash(hashedPassword)
                .build();
        passwordHistoryRepository.save(history);
    }
}
