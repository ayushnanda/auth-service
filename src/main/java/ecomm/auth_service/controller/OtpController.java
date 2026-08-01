package ecomm.auth_service.controller;

import ecomm.auth_service.constant.AuthConstants;
import ecomm.auth_service.dto.request.OtpRequestDto;
import ecomm.auth_service.dto.request.OtpVerifyDto;
import ecomm.auth_service.dto.response.TokenResponseDto;
import ecomm.auth_service.service.OtpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Handles the passwordless OTP login flow.
 * POST /api/v1/auth/otp/request  → generates and dispatches OTP
 * POST /api/v1/auth/otp/verify   → verifies OTP and issues JWT pair
 */
@Slf4j
@RestController
@RequestMapping("/api/v1/auth/otp")
public class OtpController {

    private final OtpService otpService;

    public OtpController(OtpService otpService) {
        this.otpService = otpService;
    }

    @PostMapping("/request")
    public ResponseEntity<Map<String, Object>> requestOtp(
            @Valid @RequestBody OtpRequestDto request,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();
        return ResponseEntity.ok(otpService.requestOtp(request, ipAddress));
    }

    @PostMapping("/verify")
    public ResponseEntity<TokenResponseDto> verifyOtp(
            @Valid @RequestBody OtpVerifyDto request,
            @RequestHeader(value = "User-Agent", defaultValue = "Unknown") String userAgent,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();
        return ResponseEntity.ok(otpService.verifyOtp(request, userAgent, ipAddress, userAgent));
    }
}
