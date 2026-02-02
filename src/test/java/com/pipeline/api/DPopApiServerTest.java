package com.pipeline.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.pipeline.api.facades.AlertService;
import com.pipeline.api.facades.EventService;
import com.pipeline.api.services.AlertQueryService;
import com.pipeline.api.services.EventQueryService;
import com.pipeline.auth.AuthConstants;
import com.pipeline.auth.AuthFilter;
import com.pipeline.auth.dpop.DPopProofGenerator;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.db.sqlite.SqliteEventRepository;
import com.pipeline.model.SecurityEvent;
import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end integration tests for DPoP (RFC 9449) proof-of-possession.
 * The server is started with dpopRequired=true — all requests must include
 * a valid DPoP proof bound to the client's key pair.
 */
class DPopApiServerTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test_dpop";
    private static final int TEST_PORT = 17071;
    private static final String BASE_URL = "http://localhost:" + TEST_PORT;
    private static boolean mongoAvailable;

    private static RSAKey serverKeyPair;
    private static RSAKey dpopClientKey;
    private static String dpopAdminToken;

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newHttpClient();

    private ApiServer server;
    private SqliteEventRepository eventRepository;
    private MongoAlertRepository alertRepository;

    @BeforeAll
    static void globalSetup() throws Exception {
        // Server key pair for signing/verifying access tokens
        serverKeyPair = new RSAKeyGenerator(2048).generate();

        // Client key pair for DPoP proofs
        dpopClientKey = new RSAKeyGenerator(2048).generate();

        // Generate DPoP-bound admin token with cnf.jkt claim
        dpopAdminToken = generateDpopBoundToken("admin", serverKeyPair, dpopClientKey);

        // Check MongoDB availability
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — DPoP alert tests will be skipped");
        }
    }

    @BeforeEach
    void setUp(@TempDir Path tempDir) throws Exception {
        // SQLite
        eventRepository = new SqliteEventRepository(tempDir.resolve("test.db").toString(), 100);
        eventRepository.initSchema();

        eventRepository.save(new SecurityEvent(
                "2026-01-30T12:00:00Z", "ep-001", "process_start",
                "user-001", "chrome.exe", false, null, null));
        eventRepository.save(new SecurityEvent(
                "2026-01-30T12:01:00Z", "ep-001", "file_access",
                "user-001", "notepad.exe", false, null, null));
        eventRepository.flush();

        // MongoDB
        alertRepository = new MongoAlertRepository(MONGO_URI, TEST_DB, 100);
        if (mongoAvailable) {
            alertRepository.initSchema();
            alertRepository.save(new SecurityEvent(
                    "2026-01-30T14:00:00Z", "ep-001", "process_start",
                    "user-001", "powershell.exe", true, 90, "Suspicious PowerShell execution"));
            alertRepository.flush();
        }

        // Wire up services with DPoP-enabled auth filter
        EventService eventService = new EventService(eventRepository);
        AlertService alertService = new AlertService(alertRepository);
        EventQueryService eventQueryService = new EventQueryService(eventService);
        AlertQueryService alertQueryService = new AlertQueryService(alertService);

        AuthFilter authFilter = AuthFilter.create(serverKeyPair.toPublicJWK(), true);
        server = new ApiServer(eventQueryService, alertQueryService, authFilter);
        server.start(TEST_PORT);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) server.stop();
        if (eventRepository != null) eventRepository.close();
        if (alertRepository != null) alertRepository.close();
    }

    // --- DPoP success tests ---

    @Test
    void dpopValidRequestReturns200() throws Exception {
        HttpResponse<String> response = dpopGet("/api/v1/summary/ep-001", dpopAdminToken, dpopClientKey);

        assertEquals(200, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertEquals("ep-001", json.get("endpoint_id").asText());
    }

    @Test
    void dpopAdminCanAccessAlerts() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping DPoP alert test");

        HttpResponse<String> response = dpopGet("/api/v1/alerts", dpopAdminToken, dpopClientKey);

        assertEquals(200, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("data").size() > 0);
    }

    // --- DPoP failure tests ---

    @Test
    void dpopMissingProofReturns401() throws Exception {
        // Send DPoP token but WITHOUT the DPoP proof header
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(BASE_URL + "/api/v1/summary/ep-001"))
                .header("Authorization", "DPoP " + dpopAdminToken)
                .GET()
                .build();

        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("DPoP proof required"));
    }

    @Test
    void dpopWrongUrlReturns401() throws Exception {
        // Generate proof for /api/v1/alerts but send request to /api/v1/summary/ep-001
        String proofForWrongUrl = DPopProofGenerator.generateProof(
                dpopClientKey, "GET", BASE_URL + "/api/v1/alerts", dpopAdminToken);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(BASE_URL + "/api/v1/summary/ep-001"))
                .header("Authorization", "DPoP " + dpopAdminToken)
                .header("DPoP", proofForWrongUrl)
                .GET()
                .build();

        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("DPoP proof does not match request URL"));
    }

    @Test
    void dpopWrongClientKeyReturns401() throws Exception {
        // Generate proof with a DIFFERENT client key than the one bound in the token's cnf.jkt
        RSAKey wrongClientKey = new RSAKeyGenerator(2048).generate();
        String proofWithWrongKey = DPopProofGenerator.generateProof(
                wrongClientKey, "GET", BASE_URL + "/api/v1/summary/ep-001", dpopAdminToken);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(BASE_URL + "/api/v1/summary/ep-001"))
                .header("Authorization", "DPoP " + dpopAdminToken)
                .header("DPoP", proofWithWrongKey)
                .GET()
                .build();

        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("DPoP proof key does not match token binding"));
    }

    @Test
    void dpopBearerTokenOnDpopServerReturns401() throws Exception {
        // Use "Bearer" scheme on a server that requires "DPoP"
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(BASE_URL + "/api/v1/summary/ep-001"))
                .header("Authorization", "Bearer " + dpopAdminToken)
                .GET()
                .build();

        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("DPoP token required"));
    }

    // --- Helpers ---

    private HttpResponse<String> dpopGet(String path, String token, RSAKey clientKey)
            throws IOException, InterruptedException, JOSEException {
        String proof = DPopProofGenerator.generateProof(clientKey, "GET", BASE_URL + path, token);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(BASE_URL + path))
                .header("Authorization", "DPoP " + token)
                .header("DPoP", proof)
                .GET()
                .build();

        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Generates a DPoP-bound access token with a cnf.jkt claim tied to the client key.
     */
    private static String generateDpopBoundToken(String role, RSAKey serverKey, RSAKey clientKey)
            throws Exception {
        Base64URL thumbprint = clientKey.computeThumbprint();
        Instant nowInstant = Instant.now();
        Date now = Date.from(nowInstant);

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(AuthConstants.ISSUER)
                .subject(role + "-user")
                .audience(AuthConstants.AUDIENCE)
                .expirationTime(Date.from(nowInstant.plusMillis(3600_000)))
                .notBeforeTime(now)
                .issueTime(now)
                .jwtID(java.util.UUID.randomUUID().toString())
                .claim("role", role)
                .claim("client_id", AuthConstants.CLIENT_ID)
                .claim("cnf", Map.of("jkt", thumbprint.toString()))
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                claims
        );
        jwt.sign(new RSASSASigner(serverKey));
        return jwt.serialize();
    }
}
