package ecomm.auth_service.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class CredentialRequest {
    
    @NotBlank(message = "Purpose is required (e.g., B2B_ADMIN, B2C_CUSTOMER)")
    private String purpose;

    @NotBlank(message = "Username is required")
    private String username;

    @NotBlank(message = "Email is required")
    @Email(message = "Invalid email format")
    private String email;

    @NotBlank(message = "Password is required")
    @Size(min = 8, message = "Password must be at least 8 characters")
    private String password;

    private String phone;
    private String registerNumber; // e.g., GSTIN or Company Reg Number for B2B
}
