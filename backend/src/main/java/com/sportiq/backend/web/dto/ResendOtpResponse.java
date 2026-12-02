package com.sportiq.backend.web.dto;

/**
 * @param devOtp only populated in local-demo mode when the verification email
 *               could not be delivered
 */
public record ResendOtpResponse(String message, String devOtp) {
}
