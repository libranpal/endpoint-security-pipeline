package com.pipeline.auth.dpop;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.pipeline.auth.AuthConstants;
import com.pipeline.auth.TokenGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import java.util.UUID;

/**
 * CLI tool for generating DPoP proof JWTs (RFC 9449).
 * Each proof is single-use, bound to a specific HTTP method, URL, and access token.
 */
public final class DPopProofGenerator {

    private static final Logger logger = LoggerFactory.getLogger(DPopProofGenerator.class);

    public static void main(String[] args) throws Exception {
        String keystorePath = AuthConstants.DEFAULT_DPOP_KEYSTORE_PATH;
        String keystorePassword = AuthConstants.DEFAULT_KEYSTORE_PASSWORD;
        String method = "GET";
        String url = null;
        String accessToken = null;

        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--keystore", "-ks" -> keystorePath = args[++i];
                    case "--password", "-p" -> keystorePassword = args[++i];
                    case "--method", "-m" -> method = args[++i].toUpperCase(Locale.ROOT);
                    case "--url", "-u" -> url = args[++i];
                    case "--token", "-t" -> accessToken = args[++i];
                    case "--help", "-h" -> {
                        printUsage();
                        return;
                    }
                    default -> {
                        logger.error("Unknown option: {}", args[i]);
                        printUsage();
                        return;
                    }
                }
            }
        } catch (ArrayIndexOutOfBoundsException e) {
            logger.error("Missing value for argument");
            printUsage();
            return;
        }

        if (url == null || accessToken == null) {
            logger.error("--url and --token are required");
            printUsage();
            return;
        }

        RSAKey clientKey = TokenGenerator.loadKeyPair(
                keystorePath, keystorePassword, AuthConstants.DEFAULT_DPOP_KEY_ALIAS);
        String proof = generateProof(clientKey, method, url, accessToken);

        // Output just the proof to stdout so it can be captured by scripts.
        // This is program output, not a log message — it must go to stdout.
        System.out.println(proof);

        logger.info("DPoP proof generated:");
        logger.info("  Method: {}", method);
        logger.info("  URL:    {}", url);
        logger.info("  Valid for ~30 seconds");
    }

    /**
     * Generates a DPoP proof JWT for the given request parameters.
     */
    public static String generateProof(RSAKey clientKey, String method, String url, String accessToken)
            throws JOSEException {
        // Build the DPoP proof header with type=dpop+jwt and the client's public key
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType("dpop+jwt"))
                .jwk(clientKey.toPublicJWK())
                .build();

        // Normalize htu: strip query string and fragment to match server-side comparison.
        // RFC 9449 §4.3 defines htu as the HTTP URI without query and fragment components.
        // Uses the shared helper in DPopValidator to ensure generator and validator are in sync.
        String htu = DPopValidator.stripQueryString(url);

        // Build the claims
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                // Uses SecureRandom — acceptable cost for the entropy needed here.
                .jwtID(UUID.randomUUID().toString())
                .claim("htm", method)
                .claim("htu", htu)
                .issueTime(Date.from(Instant.now()));

        // ath = Base64url(SHA-256(access_token))
        if (accessToken != null) {
            claimsBuilder.claim("ath", DPopValidator.computeAccessTokenHash(accessToken));
        }

        SignedJWT proof = new SignedJWT(header, claimsBuilder.build());
        proof.sign(new RSASSASigner(clientKey));

        return proof.serialize();
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -jar pipeline.jar dpop-proof [options]

                Options:
                  -ks, --keystore <path> DPoP client keystore (default: {})
                  -p, --password <pass>  Keystore password (default: {})
                  -m, --method <method>  HTTP method (default: GET)
                  -u, --url <url>        Full request URL (required)
                  -t, --token <token>    Access token for ath claim (required)
                  -h, --help             Show this help message""",
                AuthConstants.DEFAULT_DPOP_KEYSTORE_PATH, AuthConstants.DEFAULT_KEYSTORE_PASSWORD);
    }
}
