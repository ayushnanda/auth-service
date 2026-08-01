package ecomm.auth_service.utils;

import ecomm.auth_service.constant.AuthConstants;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Utility component for generating and parsing JWT access tokens.
 * Uses HS256 with a configurable secret key.
 * The payload contains: sub (user id), customer_id, roles[], permissions[], jti, iss.
 */
@Component
public class JwtUtils {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration-ms}")
    private long jwtExpirationMs;

    private SecretKey getSigningKey() {
        byte[] keyBytes = jwtSecret.getBytes(StandardCharsets.UTF_8);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Generates a signed JWT access token containing the user's resolved permissions and roles.
     * Permissions list enables stateless edge-validation at the API Gateway without a DB call.
     */
    public String generateAccessToken(String userId, String customerId, List<String> roles, List<String> permissions) {
        Date now = new Date();
        Date expiry = new Date(now.getTime() + jwtExpirationMs);
        return Jwts.builder()
                .subject(userId)
                .issuer(AuthConstants.JWT_ISSUER)
                .id(UUID.randomUUID().toString())                          // jti — unique token id for blacklisting
                .claim(AuthConstants.CLAIM_CUSTOMER_ID, customerId)
                .claim(AuthConstants.CLAIM_ROLES, roles)
                .claim(AuthConstants.CLAIM_PERMISSIONS, permissions)
                .claim(AuthConstants.CLAIM_TYPE, AuthConstants.JWT_TYPE_ACCESS)
                .issuedAt(now)
                .expiration(expiry)
                .signWith(getSigningKey(), Jwts.SIG.HS256)
                .compact();
    }

    public boolean validateJwtToken(String token) {
        try {
            Jwts.parser().verifyWith(getSigningKey()).build().parseSignedClaims(token);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public String getUserIdFromToken(String token) {
        return extractAllClaims(token).getSubject();
    }

    public String getJtiFromToken(String token) {
        return extractAllClaims(token).getId();
    }

    @SuppressWarnings("unchecked")
    public List<String> getPermissionsFromToken(String token) {
        return (List<String>) extractAllClaims(token).get(AuthConstants.CLAIM_PERMISSIONS, List.class);
    }

    @SuppressWarnings("unchecked")
    public List<String> getRolesFromToken(String token) {
        return (List<String>) extractAllClaims(token).get(AuthConstants.CLAIM_ROLES, List.class);
    }
}
