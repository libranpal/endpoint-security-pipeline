package com.pipeline.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * CLI tool for generating signed JWT access tokens.
 * Signs with the server's RSA private key loaded from a PKCS12 keystore.
 * Optionally generates DPoP-bound tokens.
 */
public final class TokenGenerator {

    private static final Logger logger = LoggerFactory.getLogger(TokenGenerator.class);

    // Keystore and DPoP defaults are in AuthConstants — single source of truth.

    // 1 week — intentionally long for assessment convenience.
    // Production would use minutes with refresh token rotation.
    private static final long EXPIRY_MILLIS = 7L * 24 * 60 * 60 * 1000;

    public static void main(String[] args) throws Exception {
        String role = null;
        String keystorePath = AuthConstants.DEFAULT_KEYSTORE_PATH;
        String keystorePassword = AuthConstants.DEFAULT_KEYSTORE_PASSWORD;
        String dpopKeystorePath = AuthConstants.DEFAULT_DPOP_KEYSTORE_PATH;
        boolean dpop = false;

        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--role", "-r" -> role = args[++i];
                    case "--keystore", "-ks" -> keystorePath = args[++i];
                    case "--password", "-p" -> keystorePassword = args[++i];
                    case "--dpop" -> dpop = true;
                    case "--dpop-keystore" -> dpopKeystorePath = args[++i];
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

        if (role == null) {
            logger.error("--role is required");
            printUsage();
            return;
        }

        // Validate role
        try {
            Role.valueOf(role.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            logger.error("Role must be 'admin' or 'analyst'");
            return;
        }

        // Load server signing key from keystore
        RSAKey signingKey = loadKeyPair(keystorePath, keystorePassword, AuthConstants.DEFAULT_KEY_ALIAS);
        JWSSigner signer = new RSASSASigner(signingKey);

        // Build claims
        Instant now = Instant.now();
        Instant expiry = now.plusMillis(EXPIRY_MILLIS);
        Date nowDate = Date.from(now);
        Date expiryDate = Date.from(expiry);

        // All RFC 7519 registered claims (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1):
        //   iss  - Issuer: identifies who issued the token
        //   sub  - Subject: identifies the principal (user) the token is about
        //   aud  - Audience: identifies the intended recipient (our API)
        //   exp  - Expiration Time: token must not be accepted after this time
        //   nbf  - Not Before: token must not be accepted before this time
        //   iat  - Issued At: when the token was issued
        //   jti  - JWT ID: unique identifier to prevent replay attacks
        //
        // We're bundling all necessary claims including roles in the JWT token. why?
        // it is because the API can do self-validation of the jwt token since it is
        // signed by the server using its private key so role comes contained within the token
        // making it easier to run access control. An API can/should introspect with the server
        // for token revocation when it is a sensitive ask but we would skip that part for this.
        //
        // RFC 9068 : client_id identifies which registered client application is making the request.
        // Without it, a valid token issued to one client could be used by a different client,
        // enabling token theft across applications sharing the same authorization server.
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .issuer(AuthConstants.ISSUER)
                .subject(role + "-user")
                .audience(AuthConstants.AUDIENCE)
                .expirationTime(expiryDate)
                .notBeforeTime(nowDate)
                .issueTime(nowDate)
                .jwtID(UUID.randomUUID().toString())
                .claim("role", role.toLowerCase(Locale.ROOT))
                .claim("client_id", AuthConstants.CLIENT_ID); // this ensures that we can avoid cross-client attack.

        // DPoP binding: generate client key pair via keytool and embed thumbprint
        if (dpop) {
            // we are simulating here that client has its PKI pair generated and it is sending the public key
            // before in previous step.
            RSAKey clientKey = generateDpopClientKey(
                    dpopKeystorePath, keystorePassword, AuthConstants.DEFAULT_DPOP_KEY_ALIAS);
            // server creates a thumbprint of the client's public key and adds that to the claim.
            Base64URL thumbprint = clientKey.computeThumbprint();
            claimsBuilder.claim("cnf", Map.of("jkt", thumbprint.toString()));

            logger.info("DPoP client keystore saved to: {}", dpopKeystorePath);
        }

        // Sign the token
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                claimsBuilder.build()
        );
        jwt.sign(signer);

        // Output just the token to stdout so it can be captured by scripts.
        // This is program output, not a log message — it must go to stdout.
        System.out.println(jwt.serialize());

        logger.info("Token generated:");
        // Not sensitive — role is just "admin" or "analyst", safe to log.
        logger.info("  Role:    {}", role.toLowerCase(Locale.ROOT));
        logger.info("  Expires: {}", expiryDate);
        logger.info("  DPoP:    {}", dpop ? "bound" : "none");
    }

    /**
     * Loads an RSA key pair (private + public) from a PKCS12 keystore.
     * Tries classpath first (for the bundled default keystore), then filesystem.
     */
    public static RSAKey loadKeyPair(String keystorePath, String password, String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pw = password.toCharArray();

        try (InputStream is = openKeystore(keystorePath)) {
            ks.load(is, pw);
        }

        RSAPrivateKey privateKey = (RSAPrivateKey) ks.getKey(alias, pw);
        if (privateKey == null) {
            logger.error("No key found for alias: {}", alias);
            throw new IllegalArgumentException("No key found for alias: " + alias);
        }

        Certificate cert = ks.getCertificate(alias);
        RSAPublicKey publicKey = (RSAPublicKey) cert.getPublicKey();

        return new RSAKey.Builder(publicKey).privateKey(privateKey).build();
    }

    /**
     * Loads an RSA public key (for verification only) from a PKCS12 keystore.
     * Tries classpath first (for the bundled default keystore), then filesystem.
     */
    public static RSAKey loadPublicKey(String keystorePath, String password, String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pw = password.toCharArray();

        try (InputStream is = openKeystore(keystorePath)) {
            ks.load(is, pw);
        }

        Certificate cert = ks.getCertificate(alias);
        if (cert == null) {
            logger.error("No certificate found for alias: {}", alias);
            throw new IllegalArgumentException("No certificate found for alias: " + alias);
        }
        RSAPublicKey publicKey = (RSAPublicKey) cert.getPublicKey();

        return new RSAKey.Builder(publicKey).build();
    }

    /**
     * Generates a DPoP client RSA key pair using keytool and saves it in a PKCS12 keystore.
     * Uses the JDK's keytool command — avoids internal sun.security APIs or BouncyCastle.
     *
     * @return the generated RSA key pair loaded from the new keystore
     */
    private static RSAKey generateDpopClientKey(String keystorePath, String password, String alias) throws Exception {
        String keytoolPath = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        ProcessBuilder pb = new ProcessBuilder(
                keytoolPath, "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystorePath,
                "-storepass", password,
                "-dname", "CN=dpop-client",
                "-validity", "365"
        );
        pb.redirectErrorStream(true);
        Process process = pb.start();
        int exitCode = process.waitFor();
        if (exitCode != 0) {
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            logger.error("keytool failed (exit {}): {}", exitCode, output);
            throw new RuntimeException("keytool failed (exit " + exitCode + "): " + output);
        }

        return loadKeyPair(keystorePath, password, alias);
    }

    /**
     * Opens a keystore from classpath (if the default path) or filesystem.
     */
    private static InputStream openKeystore(String path) throws Exception {
        // Try classpath first (for the bundled default keystore in the JAR)
        InputStream classpathStream = TokenGenerator.class.getClassLoader().getResourceAsStream(path);
        if (classpathStream != null) {
            return classpathStream;
        }
        // Fall back to filesystem
        return new FileInputStream(path);
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -jar pipeline.jar token [options]

                Options:
                  -r, --role <role>       Role to embed: admin or analyst (required)
                  -ks, --keystore <path>  Server keystore path (default: {} from classpath)
                  -p, --password <pass>   Keystore password (default: {})
                      --dpop              Generate DPoP-bound token and client key pair
                      --dpop-keystore <path> Path for DPoP client keystore (default: {})
                  -h, --help              Show this help message""",
                AuthConstants.DEFAULT_KEYSTORE_PATH,
                AuthConstants.DEFAULT_KEYSTORE_PASSWORD,
                AuthConstants.DEFAULT_DPOP_KEYSTORE_PATH);
    }
}
