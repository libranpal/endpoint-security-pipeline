package com.pipeline.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.pipeline.api.services.AlertQueryService;
import com.pipeline.api.facades.AlertService;
import com.pipeline.api.services.EventQueryService;
import com.pipeline.api.facades.EventService;
import com.pipeline.auth.AuthConstants;
import com.pipeline.auth.AuthFilter;
import com.pipeline.model.SecurityEvent;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.db.sqlite.SqliteEventRepository;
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
import java.util.Locale;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for ApiServer HTTP endpoints with JWT authentication.
 */
class ApiServerTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test_api";
    private static final int TEST_PORT = 17070;
    private static boolean mongoAvailable;

    private static RSAKey testKeyPair;
    private static String adminToken;
    private static String analystToken;

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newHttpClient();

    private ApiServer server;
    private SqliteEventRepository eventRepository;
    private MongoAlertRepository alertRepository;

    @BeforeAll
    static void globalSetup() throws Exception {
        // Generate test RSA key pair
        testKeyPair = new RSAKeyGenerator(2048).generate();

        // Generate test tokens
        adminToken = generateToken("admin", testKeyPair);
        analystToken = generateToken("analyst", testKeyPair);

        // Check MongoDB availability
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — alert endpoint tests will be skipped");
        }
    }

    @BeforeEach
    void setUp(@TempDir Path tempDir) throws Exception {
        // Set up SQLite via repository
        eventRepository = new SqliteEventRepository(tempDir.resolve("test.db").toString(), 100);
        eventRepository.initSchema();

        // Seed test data via repository
        for (int i = 0; i < 5; i++) {
            eventRepository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i), "ep-001", "process_start",
                    "user-001", "chrome.exe", false, null, null));
        }
        for (int i = 0; i < 3; i++) {
            eventRepository.save(new SecurityEvent(
                    String.format("2026-01-30T13:%02d:00Z", i), "ep-001", "file_access",
                    "user-001", "notepad.exe", false, null, null));
        }
        eventRepository.flush();

        // Set up MongoDB via repository
        alertRepository = new MongoAlertRepository(MONGO_URI, TEST_DB, 100);

        if (mongoAvailable) {
            alertRepository.initSchema();

            alertRepository.save(new SecurityEvent(
                    "2026-01-30T14:00:00Z", "ep-001", "process_start",
                    "user-001", "powershell.exe", true, 90, "Suspicious PowerShell execution"));
            alertRepository.save(new SecurityEvent(
                    "2026-01-30T14:01:00Z", "ep-002", "network_connection",
                    "user-002", "chrome.exe", true, 45, "Outbound connection to suspicious IP"));
            alertRepository.save(new SecurityEvent(
                    "2026-01-30T14:02:00Z", "ep-001", "file_access",
                    "user-001", "cmd.exe", true, 75, "Unauthorized file access"));
            alertRepository.flush();
        }

        EventService eventService = new EventService(eventRepository);
        AlertService alertService = new AlertService(alertRepository);
        EventQueryService eventQueryService = new EventQueryService(eventService);
        AlertQueryService alertQueryService = new AlertQueryService(alertService);

        // Create auth filter with test public key (Bearer mode, no DPoP)
        AuthFilter authFilter = AuthFilter.create(testKeyPair.toPublicJWK(), false);
        server = new ApiServer(eventQueryService, alertQueryService, authFilter);
        server.start(TEST_PORT);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) server.stop();
        if (eventRepository != null) eventRepository.close();
        if (alertRepository != null) alertRepository.close();
    }

    // --- Authentication tests ---

    @Test
    void returns401WhenNoAuthorizationHeader() throws Exception {
        HttpResponse<String> response = getNoAuth("/api/v1/summary/ep-001");
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Missing Authorization header"));
    }

    @Test
    void returns401WhenMalformedAuthorizationHeader() throws Exception {
        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "InvalidPrefix token");
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Malformed Authorization header"));
    }

    @Test
    void returns401WhenTokenSignedWithWrongKey() throws Exception {
        RSAKey wrongKey = new RSAKeyGenerator(2048).generate();
        String wrongToken = generateToken("admin", wrongKey);

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + wrongToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Invalid token signature"));
    }

    @Test
    void returns401WhenTokenExpired() throws Exception {
        String expiredToken = generateExpiredToken("admin", testKeyPair);

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + expiredToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Token expired"));
    }

    @Test
    void returns401WhenTokenHasWrongAudience() throws Exception {
        String wrongAudToken = generateTokenWithAudience("admin", testKeyPair, "wrong-api");

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + wrongAudToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Invalid token audience"));
    }

    @Test
    void returns401WhenTokenIsMalformedJwt() throws Exception {
        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer not-a-valid-jwt");
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Malformed JWT"));
    }

    @Test
    void returns401WhenTokenHasWrongIssuer() throws Exception {
        String wrongIssuerToken = generateTokenCustom(testKeyPair, builder ->
                builder.issuer("wrong-issuer")
                        .subject("admin-user")
                        .audience(AuthConstants.AUDIENCE)
                        .claim("role", "admin")
                        .claim("client_id", AuthConstants.CLIENT_ID));

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + wrongIssuerToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Invalid token issuer"));
    }

    @Test
    void returns401WhenTokenHasWrongClientId() throws Exception {
        String wrongClientToken = generateTokenCustom(testKeyPair, builder ->
                builder.issuer(AuthConstants.ISSUER)
                        .subject("admin-user")
                        .audience(AuthConstants.AUDIENCE)
                        .claim("role", "admin")
                        .claim("client_id", "wrong-client"));

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + wrongClientToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Invalid client_id"));
    }

    @Test
    void returns401WhenTokenMissingRoleClaim() throws Exception {
        String noRoleToken = generateTokenCustom(testKeyPair, builder ->
                builder.issuer(AuthConstants.ISSUER)
                        .subject("admin-user")
                        .audience(AuthConstants.AUDIENCE)
                        .claim("client_id", AuthConstants.CLIENT_ID));

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + noRoleToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("role"));
    }

    @Test
    void returns401WhenTokenNotYetValid() throws Exception {
        Date future = Date.from(Instant.now().plusMillis(3600_000));
        String notYetValidToken = generateTokenCustom(testKeyPair, builder ->
                builder.issuer(AuthConstants.ISSUER)
                        .subject("admin-user")
                        .audience(AuthConstants.AUDIENCE)
                        .notBeforeTime(future)
                        .claim("role", "admin")
                        .claim("client_id", AuthConstants.CLIENT_ID));

        HttpResponse<String> response = getWithAuth("/api/v1/summary/ep-001", "Bearer " + notYetValidToken);
        assertEquals(401, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Token not yet valid"));
    }

    // --- Authorization tests ---

    @Test
    void analystCanAccessSummaryEndpoint() throws Exception {
        HttpResponse<String> response = get("/api/v1/summary/ep-001", analystToken);
        assertEquals(200, response.statusCode());
    }

    @Test
    void analystCannotAccessAlertsEndpoint() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts", analystToken);
        assertEquals(403, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Forbidden"));
    }

    @Test
    void adminCanAccessSummaryEndpoint() throws Exception {
        HttpResponse<String> response = get("/api/v1/summary/ep-001", adminToken);
        assertEquals(200, response.statusCode());
    }

    @Test
    void adminCanAccessAlertsEndpoint() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts", adminToken);
        assertEquals(200, response.statusCode());
    }

    // --- Summary endpoint tests (with admin token) ---

    @Test
    void summaryReturns200WithCorrectDataForKnownEndpoint() throws Exception {
        HttpResponse<String> response = get("/api/v1/summary/ep-001", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals("ep-001", json.get("endpoint_id").asText());
        assertEquals(8, json.get("total_events").asInt());
        assertEquals("chrome.exe", json.get("most_frequent_process").asText());

        JsonNode breakdown = json.get("event_type_breakdown");
        assertEquals(5, breakdown.get("process_start").asInt());
        assertEquals(3, breakdown.get("file_access").asInt());
    }

    @Test
    void summaryReturns404ForUnknownEndpoint() throws Exception {
        HttpResponse<String> response = get("/api/v1/summary/ep-nonexistent", adminToken);

        assertEquals(404, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("No events found"));
    }

    @Test
    void summaryResponseHasJsonContentType() throws Exception {
        HttpResponse<String> response = get("/api/v1/summary/ep-001", adminToken);

        assertTrue(response.headers().firstValue("Content-Type")
                .orElse("").contains("application/json"));
    }

    // --- Alerts endpoint tests (with admin token) ---

    @Test
    void alertsReturns200WithPaginatedResponse() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(3, json.get("data").size());
        assertEquals(10, json.get("limit").asInt());
        assertTrue(json.get("next_cursor").isNull(), "All results fit on one page");
        assertEquals(3, json.get("count").asInt());

        // Verify results span multiple endpoints when no endpoint_id filter is applied
        java.util.Set<String> endpoints = new java.util.HashSet<>();
        for (JsonNode alert : json.get("data")) {
            endpoints.add(alert.get("endpoint_id").asText());
        }
        assertTrue(endpoints.size() > 1, "Unfiltered alerts should include multiple endpoints");
    }

    @Test
    void alertsFiltersByEndpointId() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?endpoint_id=ep-001", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(2, json.get("data").size());
        for (JsonNode alert : json.get("data")) {
            assertEquals("ep-001", alert.get("endpoint_id").asText());
        }
    }

    @Test
    void alertsFiltersByMinScore() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?min_score=80", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(1, json.get("data").size());
        assertEquals(90, json.get("data").get(0).get("alert_score").asInt());
    }

    @Test
    void alertsFiltersByMinScoreAcrossAllEndpoints() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        // Seed data has: ep-001 score=90, ep-002 score=45, ep-001 score=75
        // min_score=40 should return all 3 from both endpoints
        HttpResponse<String> response = get("/api/v1/alerts?min_score=40", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(3, json.get("data").size());

        java.util.Set<String> endpoints = new java.util.HashSet<>();
        for (JsonNode alert : json.get("data")) {
            endpoints.add(alert.get("endpoint_id").asText());
            assertTrue(alert.get("alert_score").asInt() >= 40);
        }
        assertTrue(endpoints.size() > 1,
                "min_score filter without endpoint_id should return results from multiple endpoints");
    }

    @Test
    void alertsFiltersByBothParams() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?endpoint_id=ep-001&min_score=80", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(1, json.get("data").size());
        assertEquals("ep-001", json.get("data").get(0).get("endpoint_id").asText());
        assertEquals(90, json.get("data").get(0).get("alert_score").asInt());
    }

    @Test
    void alertsReturnsEmptyListForNonMatchingFilter() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?endpoint_id=ep-nonexistent", adminToken);

        assertEquals(200, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals(0, json.get("data").size());
        assertEquals(0, json.get("count").asInt());
    }

    @Test
    void alertsDefaultReturns10MostRecentInTimestampDescOrder() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        // setUp seeds 3 alerts (14:00, 14:01, 14:02). Add 12 more for 15 total.
        for (int i = 0; i < 12; i++) {
            alertRepository.save(new SecurityEvent(
                    String.format("2026-01-30T15:%02d:00Z", i),
                    "ep-" + (i % 3 + 1), "process_start",
                    "user-001", "proc-" + i + ".exe",
                    true, 50 + i, "Alert " + i));
        }
        alertRepository.flush();

        HttpResponse<String> response = get("/api/v1/alerts", adminToken);

        assertEquals(200, response.statusCode());
        JsonNode json = mapper.readTree(response.body());
        JsonNode data = json.get("data");

        // Default limit is 10
        assertEquals(10, data.size());
        assertEquals(10, json.get("limit").asInt());
        assertFalse(json.get("next_cursor").isNull(), "15 alerts with limit 10 should have next page");

        // Verify timestamps are in strict descending order
        for (int i = 0; i < data.size() - 1; i++) {
            String current = data.get(i).get("timestamp").asText();
            String next = data.get(i + 1).get("timestamp").asText();
            assertTrue(current.compareTo(next) >= 0,
                    "Expected descending order but " + current + " came before " + next);
        }

        // The most recent should be 15:11 (last inserted)
        assertEquals("2026-01-30T15:11:00Z", data.get(0).get("timestamp").asText());
    }

    // --- Pagination tests ---

    @Test
    void alertsRespectsLimitAndCursor() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        // First page: limit=2, no cursor
        HttpResponse<String> page1 = get("/api/v1/alerts?limit=2", adminToken);
        assertEquals(200, page1.statusCode());
        JsonNode json1 = mapper.readTree(page1.body());
        assertEquals(2, json1.get("data").size());
        assertEquals(2, json1.get("limit").asInt());
        assertEquals(2, json1.get("count").asInt());
        assertFalse(json1.get("next_cursor").isNull(), "Should have next cursor");

        // Second page: limit=2, with cursor from first page
        String cursor = json1.get("next_cursor").asText();
        HttpResponse<String> page2 = get("/api/v1/alerts?limit=2&cursor=" + cursor, adminToken);
        assertEquals(200, page2.statusCode());
        JsonNode json2 = mapper.readTree(page2.body());
        assertEquals(1, json2.get("data").size());
        assertEquals(2, json2.get("limit").asInt());
        assertEquals(1, json2.get("count").asInt());
        assertTrue(json2.get("next_cursor").isNull(), "Last page should have null cursor");
    }

    @Test
    void alertsReturns400ForNegativeLimit() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?limit=-1", adminToken);
        assertEquals(400, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("limit must be non-negative"));
    }

    @Test
    void alertsReturns400ForInvalidCursor() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?cursor=not-valid-base64!!", adminToken);
        assertEquals(400, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().toLowerCase(Locale.ROOT).contains("cursor") ||
                   json.get("error").asText().toLowerCase(Locale.ROOT).contains("invalid"));
    }

    // --- Error handling tests ---

    @Test
    void alertsReturns400ForMinScoreOutOfRange() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?min_score=150", adminToken);

        assertEquals(400, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("min_score must be between 0 and 100"));
    }

    @Test
    void alertsReturns400ForNegativeMinScore() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?min_score=-5", adminToken);

        assertEquals(400, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("min_score must be between 0 and 100"));
    }

    @Test
    void alertsReturns400ForNonNumericMinScore() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running — skipping alert endpoint test");

        HttpResponse<String> response = get("/api/v1/alerts?min_score=abc", adminToken);

        assertEquals(400, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertTrue(json.get("error").asText().contains("Bad request"));
    }

    // --- 5xx error handling ---

    @Test
    void summaryReturns500WhenDatabaseFails() throws Exception {
        // Close the SQLite repository to simulate a database failure —
        // HikariCP's DataSource is shut down, so the next query throws SQLException.
        eventRepository.close();

        HttpResponse<String> response = get("/api/v1/summary/ep-001", adminToken);
        assertEquals(500, response.statusCode());

        JsonNode json = mapper.readTree(response.body());
        assertEquals("Internal server error", json.get("error").asText());
    }

    // --- Helpers ---

    private HttpResponse<String> get(String path, String token) throws IOException, InterruptedException {
        return getWithAuth(path, "Bearer " + token);
    }

    private HttpResponse<String> getNoAuth(String path) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + TEST_PORT + path))
                .GET()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> getWithAuth(String path, String authHeader) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + TEST_PORT + path))
                .header("Authorization", authHeader)
                .GET()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static String generateToken(String role, RSAKey key) throws Exception {
        return generateTokenWithClaims(role, key, AuthConstants.AUDIENCE,
                Date.from(Instant.now().plusMillis(3600_000)));
    }

    private static String generateExpiredToken(String role, RSAKey key) throws Exception {
        return generateTokenWithClaims(role, key, AuthConstants.AUDIENCE,
                Date.from(Instant.now().minusMillis(1000)));
    }

    private static String generateTokenWithAudience(String role, RSAKey key, String audience) throws Exception {
        return generateTokenWithClaims(role, key, audience,
                Date.from(Instant.now().plusMillis(3600_000)));
    }

    private static String generateTokenWithClaims(String role, RSAKey key, String audience, Date expiry)
            throws Exception {
        Date now = Date.from(Instant.now());
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(AuthConstants.ISSUER)
                .subject(role + "-user")
                .audience(audience)
                .expirationTime(expiry)
                .notBeforeTime(now)
                .issueTime(now)
                .jwtID(java.util.UUID.randomUUID().toString())
                .claim("role", role)
                .claim("client_id", AuthConstants.CLIENT_ID)
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                claims
        );
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    /**
     * Generates a token with custom claims via a builder callback.
     * Automatically sets expiry, iat, and jti — caller controls everything else.
     */
    private static String generateTokenCustom(RSAKey key, Consumer<JWTClaimsSet.Builder> customizer)
            throws Exception {
        Instant nowInstant = Instant.now();
        Date now = Date.from(nowInstant);
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .expirationTime(Date.from(nowInstant.plusMillis(3600_000)))
                .issueTime(now)
                .jwtID(java.util.UUID.randomUUID().toString());

        customizer.accept(builder);

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                builder.build()
        );
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
