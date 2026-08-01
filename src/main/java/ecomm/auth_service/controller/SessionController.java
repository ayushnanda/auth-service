package ecomm.auth_service.controller;

import ecomm.auth_service.dto.request.RefreshTokenRequest;
import ecomm.auth_service.dto.response.SessionDto;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.service.LoginService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth/sessions")
public class SessionController {

    private final LoginService loginService;

    public SessionController(LoginService loginService) {
        this.loginService = loginService;
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponseDto> refresh(
            @Valid @RequestBody RefreshTokenRequest request,
            @RequestHeader(value = "User-Agent", defaultValue = "Unknown") String userAgent,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();
        String deviceInfo = userAgent;

        return ResponseEntity.ok(loginService.refresh(request, deviceInfo, ipAddress, userAgent));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @RequestHeader(value = "X-Session-Id", required = true) String sessionId,
            @RequestHeader(value = "X-Customer-Id", required = true) String customerId) {
        
        loginService.logout(sessionId, customerId);
        return ResponseEntity.ok(Map.of("message", "Logged out successfully"));
    }

    @GetMapping
    public ResponseEntity<List<SessionDto>> getActiveSessions(
            @RequestHeader(value = "X-Customer-Id", required = true) String customerId,
            @RequestHeader(value = "X-Session-Id", required = true) String currentSessionId) {
        
        return ResponseEntity.ok(loginService.getActiveSessions(customerId, currentSessionId));
    }

    @DeleteMapping("/{sessionId}")
    public ResponseEntity<Map<String, String>> revokeSession(
            @PathVariable String sessionId,
            @RequestHeader(value = "X-Customer-Id", required = true) String customerId) {
        
        loginService.logout(sessionId, customerId);
        return ResponseEntity.ok(Map.of("message", "Session revoked successfully"));
    }

    @DeleteMapping("/all")
    public ResponseEntity<Map<String, String>> revokeAllSessions(
            @RequestHeader(value = "X-Customer-Id", required = true) String customerId,
            @RequestHeader(value = "X-Session-Id", required = true) String currentSessionId) {
        
        loginService.logoutAll(customerId, currentSessionId);
        return ResponseEntity.ok(Map.of("message", "All other sessions revoked successfully"));
    }
}
