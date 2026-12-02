package com.sportiq.backend.web.dto;

import com.sportiq.backend.entity.AppUser;

/**
 * Registration confirmation for a <b>pending</b> account. No token is issued;
 * the account becomes usable only after the emailed OTP is confirmed.
 * {@code devOtp} is only populated in local-demo mode when the verification
 * email could not be delivered.
 */
public record RegisterResponse(Long id, String email, String fullName, boolean verified, String devOtp) {

    public static RegisterResponse from(AppUser user, String devOtp) {
        return new RegisterResponse(user.getId(), user.getEmail(), user.getFullName(), user.isEmailVerified(), devOtp);
    }
}
