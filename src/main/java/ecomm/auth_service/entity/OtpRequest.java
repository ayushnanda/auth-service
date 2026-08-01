package ecomm.auth_service.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import java.time.LocalDateTime;

/**
 * Tracks OTP requests for rate limiting and verification.
 */
@Entity
@Table(name = "otp_requests")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class OtpRequest {
    @Id
    @Column(length = 36)
    private String id;

    @Column(nullable = false)
    private String identifier; // phone or email

    @Column(name = "otp_hash", nullable = false)
    private String otpHash;

    @Column(length = 20, nullable = false)
    private String purpose;

    private int attempts;

    @Column(name = "max_attempts")
    private int maxAttempts;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    private boolean verified;

    @CreationTimestamp
    @Column(name = "created_at", updatable = false)
    private LocalDateTime createdAt;
}
