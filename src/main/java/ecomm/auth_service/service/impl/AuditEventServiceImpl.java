package ecomm.auth_service.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.service.AuditEventService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Publishes audit events to the Redpanda/Kafka topic asynchronously.
 * Annotated with @Async so the login critical path is never blocked.
 * If Kafka is unavailable, it gracefully logs the event instead of crashing.
 */
@Slf4j
@Service
public class AuditEventServiceImpl implements AuditEventService {

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;

    public AuditEventServiceImpl(ObjectProvider<KafkaTemplate<String, String>> kafkaTemplateProvider,
                                 ObjectMapper objectMapper) {
        this.kafkaTemplate = kafkaTemplateProvider.getIfAvailable();
        this.objectMapper = objectMapper;
    }

    @Async
    @Override
    public void publishUserLoggedIn(String userId, String customerId, String method, String ipAddress, String device) {
        Map<String, Object> payload = Map.of(
                "event_type", AuthConstants.EVENT_USER_LOGGED_IN,
                "event_id", UUID.randomUUID().toString(),
                "timestamp", Instant.now().toString(),
                "data", Map.of(
                        "user_id", userId,
                        "customer_id", customerId,
                        "method", method,
                        "ip", ipAddress,
                        "device", device
                )
        );
        publishEvent(userId, payload);
    }

    @Async
    @Override
    public void publishUserRegistered(String userId, String customerId, String email, String phone, String method) {
        Map<String, Object> payload = Map.of(
                "event_type", AuthConstants.EVENT_USER_REGISTERED,
                "event_id", UUID.randomUUID().toString(),
                "timestamp", Instant.now().toString(),
                "data", Map.of(
                        "user_id", userId,
                        "customer_id", customerId,
                        "email", email != null ? email : "",
                        "phone", phone != null ? phone : "",
                        "method", method
                )
        );
        publishEvent(userId, payload);
    }

    private void publishEvent(String key, Map<String, Object> payload) {
        try {
            String json = objectMapper.writeValueAsString(payload);
            
            if (kafkaTemplate != null) {
                kafkaTemplate.send(AuthConstants.TOPIC_USER_EVENTS, key, json)
                        .whenComplete((result, ex) -> {
                            if (ex != null) {
                                log.error("Failed to publish Kafka event: {}", ex.getMessage());
                            } else {
                                log.debug("Published event to topic [{}] partition [{}]",
                                        AuthConstants.TOPIC_USER_EVENTS,
                                        result.getRecordMetadata().partition());
                            }
                        });
            } else {
                log.warn("KafkaTemplate is not available. Skipping audit event: {}", json);
            }
        } catch (Exception e) {
            // Never propagate audit failures to the caller
            log.error("Could not serialize audit event: {}", e.getMessage());
        }
    }
}
