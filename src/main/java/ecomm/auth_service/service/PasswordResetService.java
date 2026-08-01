package ecomm.auth_service.service;

import ecomm.auth_service.dto.request.ForgotPasswordRequest;
import ecomm.auth_service.dto.request.ResetPasswordRequest;

import java.util.Map;

public interface PasswordResetService {
    Map<String, String> requestPasswordReset(ForgotPasswordRequest request);
    Map<String, String> resetPassword(ResetPasswordRequest request);
}
