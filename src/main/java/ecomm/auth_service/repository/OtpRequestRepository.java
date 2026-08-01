package ecomm.auth_service.repository;

import ecomm.auth_service.entity.OtpRequest;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface OtpRequestRepository extends JpaRepository<OtpRequest, String> {
    Optional<OtpRequest> findTopByIdentifierAndPurposeOrderByCreatedAtDesc(String identifier, String purpose);
}
