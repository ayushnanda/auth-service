package ecomm.auth_service.dto.response;

import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class TokenResponseDto {
    private String accessToken;
    private String refreshToken;
    private String userId;
    private String customerId;
    private List<String> roles;
    private long expiresIn;
}
