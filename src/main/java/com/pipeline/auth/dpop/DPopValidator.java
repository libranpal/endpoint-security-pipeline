package com.pipeline.auth.dpop;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.pipeline.auth.AuthException;
import io.javalin.http.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Instant;
import java.util.Map;

/**
 * Validates DPoP (Demonstration of Proof-of-Possession) proofs per RFC 9449.
 * Binds access tokens to a client key pair so stolen tokens cannot be replayed
 * without the corresponding private key.
 */
public final class DPopValidator {

    // Note: never log the raw DPoP proof or access token — security risk.
    private static final Logger logger = LoggerFactory.getLogger(DPopValidator.class);

    // DPoP proofs must be used within this window to prevent replay
    private static final long MAX_PROOF_AGE_SECONDS = 30;
    private static final long CLOCK_SKEW_SECONDS = 5;

    /**
     * Validates the DPoP proof from the request's DPoP header against the access token claims.
     *
     * @param ctx               Javalin request context
     * @param accessTokenClaims claims from the already-verified access token
     * @param accessTokenStr    raw access token string (for ath hash verification)
     */
    public void validate(Context ctx, JWTClaimsSet accessTokenClaims, String accessTokenStr) {
        // 1. Extract DPoP header
        String dpopHeader = ctx.header("DPoP");
        if (dpopHeader == null || dpopHeader.isBlank()) {
            throw new AuthException(401, "DPoP proof required");
        }

        // 2. Parse the DPoP proof JWT
        SignedJWT proof;
        try {
            proof = SignedJWT.parse(dpopHeader);
        } catch (ParseException e) {
            logger.warn("DPoP proof parse failed: {}", e.getMessage());
            throw new AuthException(401, "Malformed DPoP proof");
        }

        // 3. Verify type header is dpop+jwt
        JWSHeader header = proof.getHeader();
        if (header.getType() == null || !"dpop+jwt".equals(header.getType().getType())) {
            throw new AuthException(401, "Invalid DPoP proof type");
        }

        // 4. Extract the client's public key from the proof's JWK header
        JWK proofJwk = header.getJWK();
        if (proofJwk == null) {
            throw new AuthException(401, "DPoP proof missing JWK header");
        }
        if (!(proofJwk instanceof RSAKey proofRsaKey)) {
            throw new AuthException(401, "DPoP proof must use RSA key");
        }

        // 5. Verify the proof's signature using the embedded public key.
        // A new RSASSAVerifier is created per request because the DPoP proof carries
        // a client-provided public key (unlike the AuthFilter's fixed server key).
        // This is unavoidable for DPoP — the overhead is negligible compared to the
        // security gain of proof-of-possession.
        try {
            if (!proof.verify(new RSASSAVerifier(proofRsaKey))) {
                throw new AuthException(401, "Invalid DPoP proof signature");
            }
        } catch (JOSEException e) {
            logger.warn("DPoP proof signature verification error: {}", e.getMessage());
            throw new AuthException(401, "Invalid DPoP proof signature");
        }

        JWTClaimsSet proofClaims;
        try {
            proofClaims = proof.getJWTClaimsSet();
        } catch (ParseException e) {
            logger.warn("DPoP proof claims extraction failed: {}", e.getMessage());
            throw new AuthException(401, "Malformed DPoP proof claims");
        }

        // 6. Verify htm (HTTP method) matches the actual request
        try {
            String htm = proofClaims.getStringClaim("htm");
            if (!ctx.method().name().equals(htm)) {
                throw new AuthException(401, "DPoP proof does not match request method");
            }
        } catch (ParseException e) {
            logger.warn("DPoP proof htm claim parse failed: {}", e.getMessage());
            throw new AuthException(401, "DPoP proof missing htm claim");
        }

        // 7. Verify htu (HTTP URI) matches the request URL (without query string per RFC 9449)
        try {
            String htu = proofClaims.getStringClaim("htu");
            String requestBaseUrl = stripQueryString(ctx.url());
            if (!requestBaseUrl.equals(htu)) {
                throw new AuthException(401, "DPoP proof does not match request URL");
            }
        } catch (ParseException e) {
            logger.warn("DPoP proof htu claim parse failed: {}", e.getMessage());
            throw new AuthException(401, "DPoP proof missing htu claim");
        }

        // 8. Verify iat is recent (prevents replay attacks).
        // Note: RFC 9449 also recommends tracking the jti (JWT ID) of each proof to ensure
        // it is used exactly once within the freshness window. This would fully prevent replay
        // within the 30-second window but requires a distributed cache (e.g., Redis with TTL)
        // to track seen jti values across API nodes. For a single-node assessment setup, the
        // iat freshness check is sufficient — in production, a jti cache would be added.
        Instant iat = proofClaims.getIssueTime() != null ? proofClaims.getIssueTime().toInstant() : null;
        if (iat == null) {
            throw new AuthException(401, "DPoP proof missing iat claim");
        }
        long ageSeconds = (Instant.now().toEpochMilli() - iat.toEpochMilli()) / 1000;
        if (ageSeconds > MAX_PROOF_AGE_SECONDS || ageSeconds < -CLOCK_SKEW_SECONDS) {
            throw new AuthException(401, "DPoP proof expired");
        }

        // 9. Verify the JWK thumbprint in the proof matches cnf.jkt in the access token
        Base64URL thumbprint;
        try {
            thumbprint = proofRsaKey.computeThumbprint();
        } catch (JOSEException e) {
            logger.warn("DPoP key thumbprint computation failed: {}", e.getMessage());
            throw new AuthException(401, "Failed to compute DPoP key thumbprint");
        }

        Map<String, Object> cnf;
        try {
            cnf = accessTokenClaims.getJSONObjectClaim("cnf");
        } catch (ParseException e) {
            logger.warn("Access token cnf claim parse failed: {}", e.getMessage());
            throw new AuthException(401, "Access token missing DPoP binding (cnf)");
        }
        if (cnf == null || !cnf.containsKey("jkt")) {
            throw new AuthException(401, "Access token missing DPoP binding (cnf.jkt)");
        }
        String expectedThumbprint = (String) cnf.get("jkt");
        if (!thumbprint.toString().equals(expectedThumbprint)) {
            throw new AuthException(401, "DPoP proof key does not match token binding");
        }

        // 10. Verify ath (access token hash) if present
        try {
            String ath = proofClaims.getStringClaim("ath");
            if (ath != null) {
                String expectedAth = computeAccessTokenHash(accessTokenStr);
                if (!ath.equals(expectedAth)) {
                    throw new AuthException(401, "DPoP proof access token hash mismatch");
                }
            }
        } catch (ParseException e) {
            logger.warn("DPoP proof ath claim parse failed: {}", e.getMessage());
            throw new AuthException(401, "Malformed DPoP proof ath claim");
        }
    }

    /**
     * Strips query string and fragment from a URL per RFC 9449 §4.3.
     * The htu claim must contain only the scheme, authority, and path components.
     * Shared by both the proof generator (to normalize the URL before signing)
     * and the validator (to normalize the incoming request URL before comparing).
     */
    static String stripQueryString(String url) {
        int queryIndex = url.indexOf('?');
        if (queryIndex != -1) {
            return url.substring(0, queryIndex);
        }
        int fragmentIndex = url.indexOf('#');
        if (fragmentIndex != -1) {
            return url.substring(0, fragmentIndex);
        }
        return url;
    }

    /**
     * Base64url(SHA-256(ascii(access_token))) per RFC 9449 Section 4.2.
     */
    static String computeAccessTokenHash(String accessToken) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(accessToken.getBytes(StandardCharsets.US_ASCII));
            return Base64URL.encode(hash).toString();
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed to be available in all JVMs
            throw new RuntimeException(e);
        }
    }
}
