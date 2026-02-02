package com.pipeline.db;

import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.MongoCollection;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.model.SecurityEvent;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;
import org.bson.Document;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for MongoAlertRepository. Requires a running MongoDB instance.
 * Tests are skipped if MongoDB is not reachable.
 */
class MongoAlertRepositoryTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test";
    private static boolean mongoAvailable;

    @BeforeAll
    static void checkMongoAvailability() {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — skipping MongoAlertRepository tests");
        }
    }

    @BeforeEach
    void skipIfMongoUnavailable() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);
    }

    @Test
    void insertsAlertEventsAndCreatesIndexes() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-001", 85, "High severity"));
            repo.save(alertEvent("ep-002", 42, "Medium severity"));
            repo.flush();

            // Verify via a separate client
            try (MongoClient verifyClient = MongoClients.create(MONGO_URI)) {
                MongoCollection<Document> collection =
                        verifyClient.getDatabase(TEST_DB).getCollection("alerts");

                assertEquals(2, collection.countDocuments());

                // Verify indexes (compound indexes with _id for cursor-based pagination)
                List<String> indexNames = new ArrayList<>();
                collection.listIndexes().forEach(idx -> indexNames.add(idx.getString("name")));
                assertTrue(indexNames.contains("timestamp_-1__id_-1"),
                        "Missing timestamp+_id compound index");
                assertTrue(indexNames.contains("alert_score_1_timestamp_-1__id_-1"),
                        "Missing alert_score+timestamp+_id compound index");
                assertTrue(indexNames.contains("endpoint_id_1_timestamp_-1__id_-1_alert_score_1"),
                        "Missing endpoint_id+timestamp+_id+alert_score compound index");
            }
        }
    }

    @Test
    void preservesAllAlertFields() throws Exception {
        String timestamp = Instant.now().toString();

        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(new SecurityEvent(
                    timestamp, "ep-abc", "network_connection",
                    "user-42", "powershell.exe", true, 95, "Suspicious activity"));
            repo.flush();

            // Verify via findAlerts
            CursorPage<AlertResponse> page = repo.findAlerts(null, null, 10, null);
            assertEquals(1, page.data().size());
            AlertResponse alert = page.data().getFirst();
            assertEquals(timestamp, alert.timestamp());
            assertEquals("ep-abc", alert.endpointId());
            assertEquals("network_connection", alert.eventType());
            assertEquals("user-42", alert.userId());
            assertEquals("powershell.exe", alert.processName());
            assertEquals(95, alert.alertScore());
            assertEquals("Suspicious activity", alert.alertReason());
        }
    }

    @Test
    void lookupByEndpointId() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-target", 80, "reason1"));
            repo.save(alertEvent("ep-target", 60, "reason2"));
            repo.save(alertEvent("ep-other", 50, "reason3"));
            repo.flush();

            CursorPage<AlertResponse> page = repo.findAlerts("ep-target", null, 0, null);
            assertEquals(2, page.data().size());
            assertTrue(page.data().stream().allMatch(a -> "ep-target".equals(a.endpointId())));
        }
    }

    @Test
    void lookupByAlertScore() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-001", 90, "High"));
            repo.save(alertEvent("ep-002", 30, "Low"));
            repo.save(alertEvent("ep-003", 75, "Medium"));
            repo.flush();

            // minScore uses gte, so 75 matches >= 75
            CursorPage<AlertResponse> page = repo.findAlerts(null, 75, 0, null);
            assertEquals(2, page.data().size());
            assertTrue(page.data().stream().allMatch(a -> a.alertScore() >= 75));
        }
    }

    @Test
    void flushesBatchAtThreshold() throws Exception {
        int batchSize = 3;

        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, batchSize)) {
            repo.initSchema();
            repo.save(alertEvent("ep-001", 50, "reason"));
            repo.save(alertEvent("ep-002", 60, "reason"));
            repo.save(alertEvent("ep-003", 70, "reason"));

            // Batch should have auto-flushed at threshold — verify via separate client
            try (MongoClient verifyClient = MongoClients.create(MONGO_URI)) {
                long count = verifyClient.getDatabase(TEST_DB)
                        .getCollection("alerts").countDocuments();
                assertEquals(3, count);
            }
        }
    }

    @Test
    void idempotentOnReRun() throws Exception {
        // First run
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-001", 50, "first run"));
            repo.flush();
        }

        // Second run — should drop and recreate
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-002", 60, "second run"));
            repo.flush();

            CursorPage<AlertResponse> page = repo.findAlerts(null, null, 100, null);
            assertEquals(1, page.data().size(), "Re-run should produce clean state, not duplicates");
        }
    }

    // --- Read operation tests ---

    @Test
    void findAlertsReturnsEmptyWhenNoAlerts() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();

            CursorPage<AlertResponse> page = repo.findAlerts(null, null, 0, null);
            assertTrue(page.data().isEmpty());
            assertNull(page.nextCursor());
        }
    }

    @Test
    void findAlertsWithNoFiltersReturnsUpTo10() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            for (int i = 0; i < 15; i++) {
                repo.save(alertEvent("ep-" + i, 50 + i, "Test alert " + i));
            }
            repo.flush();

            CursorPage<AlertResponse> page = repo.findAlerts(null, null, 0, null);
            assertEquals(10, page.data().size());
            assertNotNull(page.nextCursor(), "More results exist, cursor should be non-null");
        }
    }

    @Test
    void findAlertsFiltersByEndpointId() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            for (int i = 0; i < 3; i++) {
                repo.save(alertEvent("ep-target", 50 + i, "Target " + i));
            }
            for (int i = 0; i < 5; i++) {
                repo.save(alertEvent("ep-other", 50 + i, "Other " + i));
            }
            repo.flush();

            CursorPage<AlertResponse> page = repo.findAlerts("ep-target", null, 0, null);
            assertEquals(3, page.data().size());
            assertTrue(page.data().stream().allMatch(a -> "ep-target".equals(a.endpointId())));
        }
    }

    @Test
    void findAlertsFiltersByMinScore() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            repo.save(alertEvent("ep-001", 90, "High"));
            repo.save(alertEvent("ep-002", 50, "Medium"));
            repo.save(alertEvent("ep-003", 80, "High"));
            repo.save(alertEvent("ep-004", 30, "Low"));
            repo.flush();

            CursorPage<AlertResponse> page = repo.findAlerts(null, 80, 0, null);
            assertEquals(2, page.data().size());
            assertTrue(page.data().stream().allMatch(a -> a.alertScore() >= 80));
        }
    }

    @Test
    void findAlertsPaginatesWithCursor() throws Exception {
        try (MongoAlertRepository repo = new MongoAlertRepository(MONGO_URI, TEST_DB, 100)) {
            repo.initSchema();
            for (int i = 0; i < 5; i++) {
                repo.save(alertEvent("ep-" + i, 50 + i, "Alert " + i));
            }
            repo.flush();

            // Page 1: first 2
            CursorPage<AlertResponse> page1 = repo.findAlerts(null, null, 2, null);
            assertEquals(2, page1.data().size());
            assertNotNull(page1.nextCursor());

            // Page 2: next 2
            CursorPage<AlertResponse> page2 = repo.findAlerts(null, null, 2, page1.nextCursor());
            assertEquals(2, page2.data().size());
            assertNotNull(page2.nextCursor());

            // Page 3: last 1
            CursorPage<AlertResponse> page3 = repo.findAlerts(null, null, 2, page2.nextCursor());
            assertEquals(1, page3.data().size());
            assertNull(page3.nextCursor(), "Last page should have null cursor");

            // Pages should not overlap
            assertNotEquals(page1.data().getFirst().timestamp(), page2.data().getFirst().timestamp());
        }
    }

    private SecurityEvent alertEvent(String endpointId, int score, String reason) {
        return new SecurityEvent(
                Instant.now().toString(), endpointId, "process_start",
                "user-001", "powershell.exe", true, score, reason);
    }
}
