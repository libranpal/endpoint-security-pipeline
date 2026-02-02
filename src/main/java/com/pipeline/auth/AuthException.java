package com.pipeline.auth;

/**
 * Thrown by authentication/authorization filters. Carries an HTTP status code (401 or 403).
 */
public final class AuthException extends RuntimeException {

    private final int status;

    public AuthException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int status() {
        return status;
    }

    @Override
    public synchronized Throwable fillInStackTrace() {
        return this; // No stack trace needed for business-logic/auth exceptions
    }
}
