package ecomm.auth_service.repository;

import ecomm.auth_service.entity.Session;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.List;

@Repository
public interface SessionRepository extends JpaRepository<Session, String> {
    Optional<Session> findByRefreshTokenHash(String refreshTokenHash);
    
    List<Session> findByUser_CustomerIdAndRevokedFalse(String customerId);

    @Modifying
    @Query("UPDATE Session s SET s.revoked = true WHERE s.user.customerId = :customerId AND s.id != :exceptSessionId")
    void revokeAllExcept(String customerId, String exceptSessionId);

    @Modifying
    @Query("UPDATE Session s SET s.revoked = true WHERE s.user.customerId = :customerId")
    void revokeAllForUser(String customerId);
}
