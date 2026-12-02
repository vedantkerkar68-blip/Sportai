package com.sportiq.backend.service;

import com.sportiq.backend.entity.AppUser;
import com.sportiq.backend.exception.DuplicateEmailException;
import com.sportiq.backend.exception.EmailNotVerifiedException;
import com.sportiq.backend.exception.InvalidCredentialsException;
import com.sportiq.backend.exception.MailSendException;
import com.sportiq.backend.exception.OtpException;
import com.sportiq.backend.exception.ResourceNotFoundException;
import com.sportiq.backend.repository.AppUserRepository;
import com.sportiq.backend.security.JwtService;
import com.sportiq.backend.web.dto.AuthResponse;
import com.sportiq.backend.web.dto.LoginRequest;
import com.sportiq.backend.web.dto.RegisterRequest;
import com.sportiq.backend.web.dto.RegisterResponse;
import com.sportiq.backend.web.dto.ResendOtpResponse;
import com.sportiq.backend.web.dto.UserResponse;
import com.sportiq.backend.web.dto.VerifyEmailResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final OtpService otpService;
    private final MailService mailService;

    public AuthService(AppUserRepository userRepository, PasswordEncoder passwordEncoder,
                       JwtService jwtService, OtpService otpService, MailService mailService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.otpService = otpService;
        this.mailService = mailService;
    }

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        String email = normalize(request.email());
        if (userRepository.existsByEmail(email)) {
            throw new DuplicateEmailException("Email already registered");
        }
        AppUser user = new AppUser(email, passwordEncoder.encode(request.password()), request.fullName().trim());
        user = userRepository.save(user);
        String devOtp = sendOtp(user);
        return RegisterResponse.from(user, devOtp);
    }

    @Transactional(readOnly = true)
    public AuthResponse login(LoginRequest request) {
        AppUser user = userRepository.findByEmail(normalize(request.email()))
                .orElseThrow(() -> new InvalidCredentialsException("Invalid email or password"));
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Invalid email or password");
        }
        if (!user.isEmailVerified()) {
            throw new EmailNotVerifiedException("Email not verified. Check your inbox for the verification code.");
        }
        return new AuthResponse(jwtService.generateToken(user.getId(), user.getEmail()), UserResponse.from(user));
    }

    @Transactional
    public VerifyEmailResponse verifyEmail(String email, String otp) {
        AppUser user = userRepository.findByEmail(normalize(email))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (user.isEmailVerified()) {
            return new VerifyEmailResponse(user.getId(), user.getEmail(), true);
        }
        String expected = user.getOtpHash();
        if (expected == null || user.getOtpExpiresAt() == null) {
            throw new OtpException("No verification code is active. Request a new one.");
        }
        if (Instant.now().isAfter(user.getOtpExpiresAt())) {
            throw new OtpException("Verification code expired. Request a new one.");
        }
        if (!expected.equals(otpService.hash(otp))) {
            throw new OtpException("Incorrect verification code.");
        }
        user.markVerified();
        userRepository.save(user);
        return new VerifyEmailResponse(user.getId(), user.getEmail(), true);
    }

    @Transactional
    public ResendOtpResponse resendOtp(String email) {
        AppUser user = userRepository.findByEmail(normalize(email))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (user.isEmailVerified()) {
            return new ResendOtpResponse("Email already verified. You can log in.", null);
        }
        if (user.getOtpExpiresAt() != null
                && otpService.resendCooldownSeconds() > 0) {
            long remainingSeconds = java.time.Duration.between(Instant.now(), user.getOtpExpiresAt()).getSeconds();
            if (remainingSeconds > otpService.ttlSeconds() - otpService.resendCooldownSeconds()) {
                throw new OtpException("Too many requests. Try again in a moment.");
            }
        }
        String devOtp = sendOtp(user);
        String message = devOtp == null
                ? "A new verification code has been sent to your email."
                : "Email delivery is unavailable right now. Use the verification code shown below.";
        return new ResendOtpResponse(message, devOtp);
    }

    @Transactional(readOnly = true)
    public UserResponse getCurrentUser(Long userId) {
        return UserResponse.from(userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found")));
    }

    /**
     * Persists a fresh OTP and attempts delivery. A failed email must never roll
     * back account creation, so delivery errors are swallowed here. When
     * {@code sportiq.otp.expose-code} is enabled (local demo), the raw code is
     * returned so the client can finish verification without a working SMTP.
     *
     * @return the OTP to expose to the client, or {@code null} when it was emailed
     */
    private String sendOtp(AppUser user) {
        String otp = otpService.generate();
        user.setOtp(otpService.hash(otp), otpService.expiresAt());
        userRepository.save(user);
        try {
            mailService.sendVerificationOtp(user, otp, otpService.ttlSeconds());
            return null;
        } catch (MailSendException ex) {
            if (otpService.exposeCode()) {
                log.warn("Could not send verification email to {} ({}). Demo fallback OTP: {}",
                        user.getEmail(), ex.getMessage(), otp);
                return otp;
            }
            log.warn("Could not send verification email to {}: {}", user.getEmail(), ex.getMessage());
            return null;
        }
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(java.util.Locale.ROOT);
    }
}
