package ecomm.auth_service.dto.response;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SessionDto {
    private String sessionId;
    private String deviceInfo;
    private String ipAddress;
    private String userAgent;
    private boolean currentSession;
}
