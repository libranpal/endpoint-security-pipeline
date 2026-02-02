package com.pipeline.api;

import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.pipeline.api.services.AlertQueryService;
import com.pipeline.api.facades.AlertService;
import com.pipeline.model.SecurityEvent;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;
import com.pipeline.db.mongo.MongoAlertRepository;
import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for AlertQueryService. Requires a running MongoDB instance.
 * Tests are skipped if MongoDB is not reachable.
 */
class AlertQueryServiceTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test_alert_query";
    private static boolean mongoAvailable;

    private MongoAlertRepository repository;
    private AlertQueryService service;

    @BeforeAll
    static void checkMongoAvailability() {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — skipping AlertQueryService tests");
        }
    }

    @BeforeEach
    void setUp() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);

        repository = new MongoAlertRepository(MONGO_URI, TEST_DB, 100);
        repository.initSchema();

        AlertService alertService = new AlertService(repository);
        service = new AlertQueryService(alertService);
    }

    @AfterEach
    void tearDown() {
        if (repository != null) repository.close();
    }

    // --- Validation tests ---

    @Test
    void getAlertsThrowsForMinScoreOutOfRange() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);

        assertThrows(IllegalArgumentException.class, () -> service.getAlerts(null, 150, 0, null));
    }

    @Test
    void getAlertsThrowsForNegativeMinScore() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);

        assertThrows(IllegalArgumentException.class, () -> service.getAlerts(null, -5, 0, null));
    }

    @Test
    void getAlertsThrowsForNegativeLimit() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);

        assertThrows(IllegalArgumentException.class, () -> service.getAlerts(null, null, -1, null));
    }

    // --- Data tests ---

    @Test
    void getAlertsReturnsEmptyListWhenNoAlerts() throws Exception {
        CursorPage<AlertResponse> page = service.getAlerts(null, null, 0, null);
        assertTrue(page.data().isEmpty());
        assertNull(page.nextCursor());
    }

    @Test
    void getAlertsWithNoFiltersReturnsUpTo10MostRecent() throws Exception {
        seedAlerts(15);

        CursorPage<AlertResponse> page = service.getAlerts(null, null, 0, null);
        assertEquals(10, page.data().size());
        assertNotNull(page.nextCursor(), "Should have next cursor when more pages exist");
    }

    @Test
    void getAlertsWithNoFiltersReturnsSortedByTimestampDesc() throws Exception {
        seedAlerts(5);

        CursorPage<AlertResponse> page = service.getAlerts(null, null, 0, null);
        List<AlertResponse> alerts = page.data();
        assertEquals(5, alerts.size());

        // Verify descending timestamp order
        for (int i = 0; i < alerts.size() - 1; i++) {
            assertTrue(alerts.get(i).timestamp().compareTo(alerts.get(i + 1).timestamp()) >= 0,
                    "Alerts should be sorted by timestamp descending");
        }
    }

    @Test
    void getAlertsFiltersByEndpointId() throws Exception {
        seedAlertsForEndpoint("ep-target", 3);
        seedAlertsForEndpoint("ep-other", 5);

        CursorPage<AlertResponse> page = service.getAlerts("ep-target", null, 0, null);
        assertEquals(3, page.data().size());
        assertTrue(page.data().stream().allMatch(a -> "ep-target".equals(a.endpointId())));
    }

    @Test
    void getAlertsFiltersByMinScore() throws Exception {
        seedAlertWithScore("ep-001", 90);
        seedAlertWithScore("ep-002", 50);
        seedAlertWithScore("ep-003", 80);
        seedAlertWithScore("ep-004", 30);

        CursorPage<AlertResponse> page = service.getAlerts(null, 80, 0, null);
        assertEquals(2, page.data().size());
        assertTrue(page.data().stream().allMatch(a -> a.alertScore() >= 80));
    }

    @Test
    void getAlertsFiltersByBothEndpointIdAndMinScore() throws Exception {
        seedAlertWithEndpointAndScore("ep-target", 90);
        seedAlertWithEndpointAndScore("ep-target", 40);
        seedAlertWithEndpointAndScore("ep-other", 95);

        CursorPage<AlertResponse> page = service.getAlerts("ep-target", 80, 0, null);
        assertEquals(1, page.data().size());
        assertEquals("ep-target", page.data().getFirst().endpointId());
        assertEquals(90, page.data().getFirst().alertScore());
    }

    @Test
    void getAlertsReturnsEmptyForNonMatchingFilters() throws Exception {
        seedAlertsForEndpoint("ep-001", 2);

        CursorPage<AlertResponse> page = service.getAlerts("ep-nonexistent", null, 0, null);
        assertTrue(page.data().isEmpty());
    }

    @Test
    void getAlertsWithExplicitLimitOverridesDefault() throws Exception {
        seedAlertsForEndpoint("ep-target", 15);

        CursorPage<AlertResponse> page = service.getAlerts("ep-target", null, 20, null);
        assertEquals(15, page.data().size());
    }

    @Test
    void getAlertsPaginatesWithCursor() throws Exception {
        seedAlerts(5);

        CursorPage<AlertResponse> page1 = service.getAlerts(null, null, 2, null);
        assertEquals(2, page1.data().size());
        assertNotNull(page1.nextCursor());

        CursorPage<AlertResponse> page2 = service.getAlerts(null, null, 2, page1.nextCursor());
        assertEquals(2, page2.data().size());
        assertNotNull(page2.nextCursor());

        CursorPage<AlertResponse> page3 = service.getAlerts(null, null, 2, page2.nextCursor());
        assertEquals(1, page3.data().size());
        assertNull(page3.nextCursor(), "Last page should have null cursor");

        // Pages should not overlap
        assertNotEquals(page1.data().getFirst().timestamp(), page2.data().getFirst().timestamp());
    }

    @Test
    void getAlertsPreservesAllFields() throws Exception {
        repository.save(new SecurityEvent(
                "2026-01-30T12:00:00Z", "ep-abc", "network_connection",
                "user-42", "powershell.exe", true, 95, "Suspicious activity"));
        repository.flush();

        CursorPage<AlertResponse> page = service.getAlerts(null, null, 0, null);

        assertEquals(1, page.data().size());
        AlertResponse alert = page.data().getFirst();
        assertEquals("2026-01-30T12:00:00Z", alert.timestamp());
        assertEquals("ep-abc", alert.endpointId());
        assertEquals("network_connection", alert.eventType());
        assertEquals("user-42", alert.userId());
        assertEquals("powershell.exe", alert.processName());
        assertEquals(95, alert.alertScore());
        assertEquals("Suspicious activity", alert.alertReason());
    }

    // --- Seed helpers ---

    private void seedAlerts(int count) throws Exception {
        for (int i = 0; i < count; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i),
                    "ep-" + i, "process_start", "user-001", "chrome.exe",
                    true, 50 + i, "Test alert " + i));
        }
        repository.flush();
    }

    private void seedAlertsForEndpoint(String endpointId, int count) throws Exception {
        for (int i = 0; i < count; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i),
                    endpointId, "process_start", "user-001", "chrome.exe",
                    true, 50 + i, "Test alert " + i));
        }
        repository.flush();
    }

    private void seedAlertWithScore(String endpointId, int score) throws Exception {
        seedAlertWithEndpointAndScore(endpointId, score);
    }

    private void seedAlertWithEndpointAndScore(String endpointId, int score) throws Exception {
        repository.save(new SecurityEvent(
                "2026-01-30T12:00:00Z", endpointId, "process_start",
                "user-001", "chrome.exe", true, score, "Test alert score=" + score));
        repository.flush();
    }
}
