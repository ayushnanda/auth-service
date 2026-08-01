package ecomm.auth_service.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;
import java.time.LocalDateTime;

/**
 * Represents a registered user/customer in the system.
 */
@Entity
@Table(name = "customer")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User {
    
    @Id
    @Column(name = "customer_id", length = 36, nullable = false)
    private String customerId; // Keeping UUID for architectural scalability

    @Column(unique = true)
    private String username;

    @Column(name = "customer_type")
    private String customerType;

    @Column(unique = true)
    private String email;

    @Column(length = 20, unique = true)
    private String phone;

    @Column(name = "password_hash")
    private String passwordHash;

    @Column(nullable = false, length = 20)
    private String status;

    @Column(name = "mfa_enabled")
    private boolean mfaEnabled;

    @Column(name = "email_verified")
    private boolean emailVerified;

    /**
     * Social auth provider: GOOGLE, APPLE, or null for password-based accounts.
     */
    @Column(name = "provider", length = 20)
    private String provider;

    /**
     * The subject ID returned by the OAuth provider (e.g. Google sub claim).
     */
    @Column(name = "provider_id", length = 255)
    private String providerId;

    @Column(name = "last_login_at")
    private LocalDateTime lastLoginAt;

    @Column(name = "failed_attempts")
    private int failedAttempts;

    @Column(name = "locked_until")
    private LocalDateTime lockedUntil;

    @CreationTimestamp
    @Column(name = "created_at", updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at")
    private LocalDateTime updatedAt;
}
