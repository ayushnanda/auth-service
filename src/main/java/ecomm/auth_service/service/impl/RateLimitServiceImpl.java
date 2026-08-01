package ecomm.auth_service.service.impl;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.exception.AuthErrorCode;
import ecomm.auth_service.exception.RateLimitException;
import ecomm.auth_service.service.RateLimitService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Redis-backed sliding window rate limiter.
 * Increments a counter per identifier and enforces TTL-based expiry.
 */
@Service
public class RateLimitServiceImpl implements RateLimitService {

    private final StringRedisTemplate redisTemplate;

    @Value("${app.rate-limit.otp.max-requests:3}")
    private int otpMaxRequests;

    @Value("${app.rate-limit.otp.window-seconds:300}")
    private long otpWindowSeconds;

    @Value("${app.rate-limit.login.max-requests:10}")
    private int loginMaxRequests;

    @Value("${app.rate-limit.login.window-seconds:900}")
    private long loginWindowSeconds;

    public RateLimitServiceImpl(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void checkOtpRateLimit(String identifier) {
        String key = AuthConstants.REDIS_KEY_OTP_RATE + identifier;
        checkLimit(key, otpMaxRequests, otpWindowSeconds);
    }

    @Override
    public void checkLoginRateLimit(String ipAddress) {
        String key = AuthConstants.REDIS_KEY_LOGIN_RATE + ipAddress;
        checkLimit(key, loginMaxRequests, loginWindowSeconds);
    }

    private void checkLimit(String key, int maxRequests, long windowSeconds) {
        Long count = redisTemplate.opsForValue().increment(key);
        if (count == null) {
            throw new RateLimitException(AuthErrorCode.AUTH_010.getMessage());
        }
        // On first hit, set the expiry window
        if (count == 1) {
            redisTemplate.expire(key, Duration.ofSeconds(windowSeconds));
        }
        if (count > maxRequests) {
            throw new RateLimitException(AuthErrorCode.AUTH_010.getMessage());
        }
    }
}
