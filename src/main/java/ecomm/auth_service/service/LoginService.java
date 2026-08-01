package ecomm.auth_service.service;

import ecomm.auth_service.dto.request.LoginRequest;
import ecomm.auth_service.dto.request.RefreshTokenRequest;
import ecomm.auth_service.dto.response.SessionDto;
import ecomm.auth_service.dto.response.TokenResponseDto;

import java.util.List;

public interface LoginService {
    TokenResponseDto login(LoginRequest request, String deviceInfo, String ipAddress, String userAgent);
    TokenResponseDto refresh(RefreshTokenRequest request, String deviceInfo, String ipAddress, String userAgent);
    void logout(String sessionId, String customerId);
    void logoutAll(String customerId, String currentSessionId);
    List<SessionDto> getActiveSessions(String customerId, String currentSessionId);
}
