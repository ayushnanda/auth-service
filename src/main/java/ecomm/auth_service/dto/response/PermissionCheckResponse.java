package ecomm.auth_service.dto.response;

import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class PermissionCheckResponse {
    private boolean allowed;
    private String reason;
}
