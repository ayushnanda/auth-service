package ecomm.auth_service.dto.response;

import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class UserContextResponse {
    private String userId;
    private String customerId;
    private String email;
    private String phone;
    private List<String> roles;
    private List<String> permissions;
}
