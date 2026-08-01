package ecomm.auth_service.service;

/**
 * Publishes auth domain events to Kafka/Redpanda asynchronously.
 * Fire-and-forget: login path is never blocked by audit failures.
 */
public interface AuditEventService {
    void publishUserLoggedIn(String userId, String customerId, String method, String ipAddress, String device);
    void publishUserRegistered(String userId, String customerId, String email, String phone, String method);
}
