package ecomm.auth_service.dto.response;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class CredentialResponse {
    private String email;
    private String response;
    private String status_code;
    private String customer_id;
}
