package ecomm.auth_service.service;

import ecomm.auth_service.dto.request.CredentialRequest;
import ecomm.auth_service.dto.response.CredentialResponse;
import ecomm.auth_service.entity.User;

public interface RegistrationService {
    CredentialResponse registerUser(CredentialRequest request);
    void updatePassword(String userId, String newPassword);

}
