package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class PermissionCheckRequest {
    @NotBlank(message = "user_id is required")
    private String userId;

    @NotBlank(message = "resource is required")
    private String resource;

    @NotBlank(message = "action is required")
    private String action;
}
