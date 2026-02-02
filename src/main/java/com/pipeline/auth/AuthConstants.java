package com.pipeline.auth;

/**
 * Shared authentication and authorization constants used across the auth package.
 *
 * <p>Centralizes identity values (issuer, audience, client_id) and keystore
 * defaults so that token generation, proof generation, and token validation
 * all reference a single source of truth.
 *
 * <p>Class-internal constants (e.g., bearer/dpop prefixes, proof age limits,
 * token expiry) remain in their respective classes.
 */
public final class AuthConstants {

    private AuthConstants() {} // utility class

    // --- JWT identity claims ---

    /** Issuer — identifies who signed the token. */
    public static final String ISSUER = "endpoint-security-pipeline";
    /** Resource server identifier — the intended recipient of the token. */
    public static final String AUDIENCE = "endpoint-security-api";
    /**
     * Hardcoded client_id for this assessment. In production, each registered OAuth2 client
     * would have a unique client_id and the authorization server would validate it during
     * the token exchange. Without client_id validation, a token issued to one application
     * could be replayed by a different application sharing the same auth server.
     */
    public static final String CLIENT_ID = "pipeline-cli-client";

    // --- Keystore defaults (assessment convenience — production uses HSM/cloud provider) ---

    public static final String DEFAULT_KEYSTORE_PATH = "keystore.p12";
    public static final String DEFAULT_KEYSTORE_PASSWORD = "changeit";
    public static final String DEFAULT_KEY_ALIAS = "server";

    // --- DPoP client keystore defaults ---

    public static final String DEFAULT_DPOP_KEYSTORE_PATH = "dpop-client.p12";
    public static final String DEFAULT_DPOP_KEY_ALIAS = "dpop-client";
}
