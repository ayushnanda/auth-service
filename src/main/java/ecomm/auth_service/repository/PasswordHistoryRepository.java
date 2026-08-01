package ecomm.auth_service.repository;

import ecomm.auth_service.entity.PasswordHistory;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface PasswordHistoryRepository extends JpaRepository<PasswordHistory, String> {
    List<PasswordHistory> findTop3ByUserIdOrderByCreatedAtDesc(String userId);
}
