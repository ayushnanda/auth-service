package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class SocialAuthRequest {
    @NotBlank(message = "id_token is required")
    private String idToken;

    @NotBlank(message = "provider is required (GOOGLE or APPLE)")
    private String provider;
}
