package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class OtpVerifyDto {
    @NotBlank(message = "Request ID is required")
    private String requestId;

    @NotBlank(message = "OTP is required")
    private String otp;
}
