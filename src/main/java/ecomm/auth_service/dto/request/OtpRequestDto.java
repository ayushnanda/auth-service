package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

@Data
public class OtpRequestDto {
    @NotBlank(message = "Identifier (email or phone) is required")
    private String identifier;

    @NotBlank(message = "Type is required")
    @Pattern(regexp = "SMS|EMAIL", message = "Type must be SMS or EMAIL")
    private String type;

    @NotBlank(message = "Purpose is required")
    @Pattern(regexp = "LOGIN|VERIFY_EMAIL|VERIFY_PHONE|RESET_PASSWORD", message = "Invalid purpose")
    private String purpose;
}
