package com.pipeline.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.pipeline.auth.dpop.DPopValidator;
import io.javalin.http.Context;
import org.jetbrains.annotations.NotNull;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.text.ParseException;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

/**
 * JWT authentication filter. Validates signature (RS256), expiry, audience, and role claim.
 * Optionally enforces DPoP proof-of-possession when dpopRequired is true.
 */
public final class AuthFilter {

    private static final Logger logger = LoggerFactory.getLogger(AuthFilter.class);

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String DPOP_PREFIX = "DPoP ";

    private final JWSVerifier verifier;
    // DPoP binds the token to the client's key pair, preventing replay by a different client
    // that intercepted the token (proof-of-possession per RFC 9449).
    private final boolean dpopRequired;
    private final DPopValidator dpopValidator;

    /**
     * Creates an AuthFilter. Use {@link #create(RSAKey, boolean)} to handle
     * the checked exception from RSA verifier construction.
     */
    private AuthFilter(JWSVerifier verifier, boolean dpopRequired) {
        this.verifier = verifier;
        this.dpopRequired = dpopRequired;
        this.dpopValidator = dpopRequired ? new DPopValidator() : null;
    }

    /**
     * Static factory — performs all fallible work (RSA verifier creation) before
     * constructing the object, avoiding a half-initialized instance if the key is invalid.
     */
    public static AuthFilter create(RSAKey publicKey, boolean dpopRequired) throws JOSEException {
        JWSVerifier verifier = new RSASSAVerifier(publicKey);
        return new AuthFilter(verifier, dpopRequired);
    }

    /**
     * Validates the JWT from the Authorization header and sets the "role" attribute on the context.
     * Throws AuthException (401) on any authentication failure.
     */
    public void authenticate(Context ctx) {
        // Note to self: make sure we never log the jwt token.

        // 1. Extract Authorization header
        String authHeader = ctx.header("Authorization");
        if (authHeader == null || authHeader.isBlank()) {
            throw new AuthException(401, "Missing Authorization header");
        }

        // 2. Parse header — expect "Bearer <token>" or "DPoP <token>" depending on mode
        String tokenStr = getTokenStr(authHeader);

        // 3. Parse and verify JWT signature
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(tokenStr);
        } catch (ParseException e) {
            logger.warn("JWT parse failed: {}", e.getMessage());
            throw new AuthException(401, "Malformed JWT");
        }

        try {
            if (!jwt.verify(verifier)) {
                logger.warn("JWT signature verification failed for alg={}", jwt.getHeader().getAlgorithm());
                throw new AuthException(401, "Invalid token signature");
            }
        } catch (JOSEException e) {
            logger.warn("JWT signature verification error: {}", e.getMessage());
            throw new AuthException(401, "Invalid token signature");
        }

        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            logger.warn("JWT claims extraction failed: {}", e.getMessage());
            throw new AuthException(401, "Malformed JWT claims");
        }

        // 4. Check issuer (RFC 7519 §4.1.1)
        String issuer = claims.getIssuer();
        if (issuer == null || !AuthConstants.ISSUER.equals(issuer)) {
            throw new AuthException(401, "Invalid token issuer");
        }

        // 5. Check expiry (RFC 7519 §4.1.4)
        // Strict comparison is appropriate for a single-node assessment setup.
        // In production with distributed API nodes, we'd allow ~60 seconds of clock skew
        // (e.g., new Date(now.getTime() - 60_000).after(exp)) to tolerate NTP drift
        // between the authorization server and API nodes.
        Instant exp = claims.getExpirationTime() != null ? claims.getExpirationTime().toInstant() : null;
        if (exp == null || Instant.now().isAfter(exp)) {
            throw new AuthException(401, "Token expired");
        }

        // 6. Check not-before (RFC 7519 §4.1.5)
        // Same clock skew consideration applies here — production would add a tolerance
        // window so tokens issued by a slightly-ahead auth server aren't rejected.
        Instant nbf = claims.getNotBeforeTime() != null ? claims.getNotBeforeTime().toInstant() : null;
        if (nbf != null && Instant.now().isBefore(nbf)) {
            throw new AuthException(401, "Token not yet valid");
        }

        // 7. Check audience (RFC 7519 §4.1.3)
        List<String> audiences = claims.getAudience();
        if (audiences == null || !audiences.contains(AuthConstants.AUDIENCE)) {
            throw new AuthException(401, "Invalid token audience");
        }

        // 8. Check client_id — prevents token replay across different client applications
        String clientId;
        try {
            clientId = claims.getStringClaim("client_id");
        } catch (ParseException e) {
            logger.warn("Failed to extract client_id claim: {}", e.getMessage());
            throw new AuthException(401, "Token missing required 'client_id' claim");
        }
        if (clientId == null || !AuthConstants.CLIENT_ID.equals(clientId)) {
            throw new AuthException(401, "Invalid client_id");
        }

        // 9. Extract role
        String roleStr;
        try {
            roleStr = claims.getStringClaim("role");
        } catch (ParseException e) {
            logger.warn("Failed to extract role claim: {}", e.getMessage());
            throw new AuthException(401, "Token missing required 'role' claim");
        }
        if (roleStr == null) {
            throw new AuthException(401, "Token missing required 'role' claim");
        }

        Role role;
        try {
            role = Role.valueOf(roleStr.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            logger.warn("Unknown role in token: {}", roleStr);
            throw new AuthException(401, "Unknown role: " + roleStr);
        }

        // 10. DPoP proof-of-possession validation (if enabled)
        if (dpopRequired) {
            dpopValidator.validate(ctx, claims, tokenStr);
        }

        // 11. Store role and subject on context for the access manager and audit logging
        ctx.attribute("role", role);
        ctx.attribute("subject", claims.getSubject());
    }

    private @NotNull String getTokenStr(String authHeader) {
        if (dpopRequired) {
            if (!authHeader.startsWith(DPOP_PREFIX)) {
                throw new AuthException(401, "DPoP token required, use 'Authorization: DPoP <token>'");
            }
            return authHeader.substring(DPOP_PREFIX.length());
        } else {
            if (!authHeader.startsWith(BEARER_PREFIX)) {
                throw new AuthException(401, "Malformed Authorization header, expected 'Bearer <token>'");
            }
            return authHeader.substring(BEARER_PREFIX.length());
        }
    }
}
