package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class LoginRequest {
    @NotBlank(message = "Identifier (Email/Username) is required")
    private String identifier;

    @NotBlank(message = "Password is required")
    private String password;
}
