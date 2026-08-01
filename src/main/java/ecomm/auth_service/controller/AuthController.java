package ecomm.auth_service.controller;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.*;
import ecomm.auth_service.dto.response.CredentialResponse;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.AuthException;
import ecomm.auth_service.repository.UserRepository;
import ecomm.auth_service.service.RegistrationService;
import ecomm.auth_service.service.PasswordResetService;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@Slf4j
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final RegistrationService registrationService;
    private final PasswordResetService passwordResetService;
    private final ecomm.auth_service.service.LoginService loginService;

    public AuthController(UserRepository userRepository, 
                          RegistrationService registrationService,
                          PasswordResetService passwordResetService,
                          ecomm.auth_service.service.LoginService loginService){
        this.userRepository = userRepository;
        this.registrationService = registrationService;
        this.passwordResetService = passwordResetService;
        this.loginService = loginService;
    }

    @PostMapping("/emailcheck")
    public ResponseEntity<Map<String, Boolean>> checkEmail(@Valid @RequestBody EmailCheckRequest request) {
        log.info("Request for Email Check:"+request.toString());
        boolean exists = userRepository.existsByEmail(request.getEmail());
        log.info("Response for Email Check:"+exists);
        return ResponseEntity.ok(Map.of(AuthConstants.KEY_EXISTS, exists));
    }

    @PostMapping("/register")
    public ResponseEntity<CredentialResponse> registerCustomer(@Valid @RequestBody CredentialRequest credentialRequest) {
        if (userRepository.existsByEmail(credentialRequest.getEmail())) {
            throw new AuthException(AuthErrorCode.AUTH_001); 
        }
        if (userRepository.existsByUsername(credentialRequest.getUsername())) {
            throw new AuthException(AuthErrorCode.AUTH_004); 
        }

        CredentialResponse response = registrationService.registerUser(credentialRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }


    @PostMapping("/password/forgot")
    public ResponseEntity<Map<String, String>> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        return ResponseEntity.ok(passwordResetService.requestPasswordReset(request));
    }

    @PostMapping("/password/reset")
    public ResponseEntity<Map<String, String>> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        return ResponseEntity.ok(passwordResetService.resetPassword(request));
    }

    @PostMapping("/login")
    public ResponseEntity<ecomm.auth_service.dto.response.TokenResponseDto> login(
            @Valid @RequestBody LoginRequest request,
            @RequestHeader(value = "User-Agent", defaultValue = "Unknown") String userAgent,
            jakarta.servlet.http.HttpServletRequest httpRequest) {
        
        String ipAddress = httpRequest.getRemoteAddr();
        String deviceInfo = userAgent; // Simplified for this implementation
        
        return ResponseEntity.ok(loginService.login(request, deviceInfo, ipAddress, userAgent));
    }

}