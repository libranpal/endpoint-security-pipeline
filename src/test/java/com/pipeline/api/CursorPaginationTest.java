package com.pipeline.api;

import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.model.SecurityEvent;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;
import org.bson.Document;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive integration tests for cursor-based pagination.
 * Covers edge cases: exact page boundaries, duplicate timestamps,
 * full traversal with no duplicates/gaps, empty collections,
 * single items, and cursor + filter interactions.
 */
class CursorPaginationTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test_cursor";
    private static boolean mongoAvailable;

    private MongoAlertRepository repository;

    @BeforeAll
    static void checkMongoAvailability() {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — skipping CursorPagination tests");
        }
    }

    @BeforeEach
    void setUp() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);

        repository = new MongoAlertRepository(MONGO_URI, TEST_DB, 100);
        repository.initSchema();
    }

    @AfterEach
    void tearDown() {
        if (repository != null) repository.close();
    }

    // --- Edge case: exact page boundary (total = pageSize) ---

    @Test
    void exactPageBoundaryTotalEqualsPageSize() throws Exception {
        // 10 records, page size 10 — first page returns all, next page returns empty
        seedDistinctTimestampAlerts(10);

        CursorPage<AlertResponse> page1 = repository.findAlerts(null, null, 10, null);
        assertEquals(10, page1.data().size());
        // When count == limit, a cursor is returned even though next page may be empty.
        // This is standard behavior — the client must fetch the next page to discover it's empty.
        assertNotNull(page1.nextCursor(), "Cursor exists because count == limit");

        // Fetching with that cursor returns empty
        CursorPage<AlertResponse> page2 = repository.findAlerts(null, null, 10, page1.nextCursor());
        assertEquals(0, page2.data().size());
        assertNull(page2.nextCursor(), "Empty page should have null cursor");
    }

    @Test
    void exactPageBoundaryTotalIsMultipleOfPageSize() throws Exception {
        // 6 records, page size 3 — exactly 2 full pages, 3rd page empty
        seedDistinctTimestampAlerts(6);

        CursorPage<AlertResponse> page1 = repository.findAlerts(null, null, 3, null);
        assertEquals(3, page1.data().size());
        assertNotNull(page1.nextCursor());

        CursorPage<AlertResponse> page2 = repository.findAlerts(null, null, 3, page1.nextCursor());
        assertEquals(3, page2.data().size());
        assertNotNull(page2.nextCursor());

        CursorPage<AlertResponse> page3 = repository.findAlerts(null, null, 3, page2.nextCursor());
        assertEquals(0, page3.data().size());
        assertNull(page3.nextCursor());
    }

    // --- Edge case: empty collection ---

    @Test
    void emptyCollectionReturnsNullCursor() throws Exception {
        CursorPage<AlertResponse> page = repository.findAlerts(null, null, 10, null);
        assertTrue(page.data().isEmpty());
        assertNull(page.nextCursor());
    }

    // --- Edge case: single item ---

    @Test
    void singleItemReturnsNullCursor() throws Exception {
        seedDistinctTimestampAlerts(1);

        CursorPage<AlertResponse> page = repository.findAlerts(null, null, 10, null);
        assertEquals(1, page.data().size());
        assertNull(page.nextCursor(), "Single item fits on one page, no cursor needed");
    }

    // --- Edge case: fewer results than page size ---

    @Test
    void fewerResultsThanPageSizeReturnsNullCursor() throws Exception {
        seedDistinctTimestampAlerts(3);

        CursorPage<AlertResponse> page = repository.findAlerts(null, null, 10, null);
        assertEquals(3, page.data().size());
        assertNull(page.nextCursor());
    }

    // --- Full traversal: verify no duplicates and no gaps ---

    @Test
    void fullTraversalReturnsAllItemsNoDuplicatesNoGaps() throws Exception {
        int totalAlerts = 25;
        int pageSize = 7;
        seedDistinctTimestampAlerts(totalAlerts);

        List<AlertResponse> allCollected = new ArrayList<>();
        String cursor = null;
        int pageCount = 0;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts(null, null, pageSize, cursor);
            allCollected.addAll(page.data());
            cursor = page.nextCursor();
            pageCount++;

            // Safety: prevent infinite loops in case of bug
            assertTrue(pageCount <= 10, "Too many pages — possible infinite loop");
        } while (cursor != null);

        // Should have collected ALL 25 alerts
        assertEquals(totalAlerts, allCollected.size(),
                "Full traversal should return exactly " + totalAlerts + " items");

        // Verify no duplicates (by timestamp, which are distinct)
        Set<String> timestamps = new HashSet<>();
        for (AlertResponse alert : allCollected) {
            assertTrue(timestamps.add(alert.timestamp()),
                    "Duplicate timestamp found: " + alert.timestamp());
        }

        // Verify descending order is maintained across pages
        for (int i = 0; i < allCollected.size() - 1; i++) {
            assertTrue(allCollected.get(i).timestamp().compareTo(allCollected.get(i + 1).timestamp()) >= 0,
                    "Sort order violated between items " + i + " and " + (i + 1));
        }
    }

    // --- Duplicate timestamps: compound cursor ---

    @Test
    void duplicateTimestampsAreHandledCorrectly() throws Exception {
        // Insert 8 alerts, all with the SAME timestamp — only _id distinguishes them
        String sameTimestamp = "2026-01-30T12:00:00Z";
        for (int i = 0; i < 8; i++) {
            repository.save(new SecurityEvent(
                    sameTimestamp, "ep-" + i, "process_start",
                    "user-001", "chrome.exe", true, 50 + i,
                    "Alert with duplicate timestamp " + i));
        }
        repository.flush();

        // Page through with page size 3
        List<AlertResponse> allCollected = new ArrayList<>();
        String cursor = null;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts(null, null, 3, cursor);
            allCollected.addAll(page.data());
            cursor = page.nextCursor();
        } while (cursor != null);

        // Must collect all 8 despite identical timestamps
        assertEquals(8, allCollected.size(),
                "All 8 alerts with same timestamp should be returned across pages");

        // Verify no duplicates (by endpoint_id, since timestamps are all identical)
        Set<String> endpointIds = new HashSet<>();
        for (AlertResponse alert : allCollected) {
            assertTrue(endpointIds.add(alert.endpointId()),
                    "Duplicate endpoint found: " + alert.endpointId());
        }
    }

    @Test
    void mixedUniqueAndDuplicateTimestamps() throws Exception {
        // Mix of unique and duplicate timestamps to test both cursor types
        repository.save(new SecurityEvent("2026-01-30T15:00:00Z", "ep-A", "process_start",
                "user-001", "chrome.exe", true, 90, "Unique ts A"));
        repository.save(new SecurityEvent("2026-01-30T14:00:00Z", "ep-B", "process_start",
                "user-001", "chrome.exe", true, 85, "Duplicate ts B"));
        repository.save(new SecurityEvent("2026-01-30T14:00:00Z", "ep-C", "process_start",
                "user-001", "chrome.exe", true, 80, "Duplicate ts C"));
        repository.save(new SecurityEvent("2026-01-30T14:00:00Z", "ep-D", "process_start",
                "user-001", "chrome.exe", true, 75, "Duplicate ts D"));
        repository.save(new SecurityEvent("2026-01-30T13:00:00Z", "ep-E", "process_start",
                "user-001", "chrome.exe", true, 70, "Unique ts E"));
        repository.flush();

        // Page size 2: should handle transition from unique → duplicate → unique timestamps
        List<AlertResponse> allCollected = new ArrayList<>();
        String cursor = null;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts(null, null, 2, cursor);
            allCollected.addAll(page.data());
            cursor = page.nextCursor();
        } while (cursor != null);

        assertEquals(5, allCollected.size(), "All 5 alerts should be returned");

        // First should be most recent (15:00)
        assertEquals("2026-01-30T15:00:00Z", allCollected.getFirst().timestamp());
        // Last should be oldest (13:00)
        assertEquals("2026-01-30T13:00:00Z", allCollected.getLast().timestamp());
    }

    // --- Cursor + filter interaction ---

    @Test
    void cursorPaginationWorksWithEndpointFilter() throws Exception {
        // 7 alerts for ep-target, 5 for ep-other
        for (int i = 0; i < 7; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i), "ep-target",
                    "process_start", "user-001", "chrome.exe", true, 50 + i, "Target " + i));
        }
        for (int i = 0; i < 5; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T13:%02d:00Z", i), "ep-other",
                    "process_start", "user-002", "notepad.exe", true, 60 + i, "Other " + i));
        }
        repository.flush();

        // Page through ep-target only with page size 3
        List<AlertResponse> collected = new ArrayList<>();
        String cursor = null;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts("ep-target", null, 3, cursor);
            collected.addAll(page.data());
            cursor = page.nextCursor();
        } while (cursor != null);

        assertEquals(7, collected.size(), "Should get exactly 7 ep-target alerts");
        assertTrue(collected.stream().allMatch(a -> "ep-target".equals(a.endpointId())),
                "All results should be for ep-target");
    }

    @Test
    void cursorPaginationWorksWithMinScoreFilter() throws Exception {
        // Insert alerts with varying scores
        for (int i = 0; i < 12; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i), "ep-" + i,
                    "process_start", "user-001", "chrome.exe", true,
                    30 + (i * 5), "Alert score=" + (30 + i * 5)));
        }
        repository.flush();
        // Scores: 30, 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 85
        // min_score=60 should match: 60, 65, 70, 75, 80, 85 = 6 alerts

        List<AlertResponse> collected = new ArrayList<>();
        String cursor = null;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts(null, 60, 2, cursor);
            collected.addAll(page.data());
            cursor = page.nextCursor();
        } while (cursor != null);

        assertEquals(6, collected.size(), "Should get 6 alerts with score >= 60");
        assertTrue(collected.stream().allMatch(a -> a.alertScore() >= 60));
    }

    @Test
    void cursorPaginationWorksWithBothFilters() throws Exception {
        // 5 alerts for ep-target with scores 40, 50, 60, 70, 80
        for (int i = 0; i < 5; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T12:%02d:00Z", i), "ep-target",
                    "process_start", "user-001", "chrome.exe", true,
                    40 + (i * 10), "Target " + i));
        }
        // 3 alerts for ep-other with high scores
        for (int i = 0; i < 3; i++) {
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T13:%02d:00Z", i), "ep-other",
                    "process_start", "user-002", "notepad.exe", true,
                    80 + (i * 5), "Other " + i));
        }
        repository.flush();

        // Filter: ep-target with min_score=60 → should match scores 60, 70, 80 = 3 alerts
        List<AlertResponse> collected = new ArrayList<>();
        String cursor = null;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts("ep-target", 60, 2, cursor);
            collected.addAll(page.data());
            cursor = page.nextCursor();
        } while (cursor != null);

        assertEquals(3, collected.size());
        assertTrue(collected.stream().allMatch(a ->
                "ep-target".equals(a.endpointId()) && a.alertScore() >= 60));
    }

    // --- Page size variations ---

    @Test
    void pageSizeOfOneTraversesCorrectly() throws Exception {
        seedDistinctTimestampAlerts(5);

        List<AlertResponse> collected = new ArrayList<>();
        String cursor = null;
        int pages = 0;

        do {
            CursorPage<AlertResponse> page = repository.findAlerts(null, null, 1, cursor);
            collected.addAll(page.data());
            cursor = page.nextCursor();
            pages++;
            assertTrue(pages <= 10, "Too many pages");
        } while (cursor != null);

        assertEquals(5, collected.size());
        // With page size 1, we need 5 data-bearing pages + 1 empty terminal page
        // (but the loop exits when cursor is null, which happens on the 5th page fetch
        //  only if that page returns exactly 1 item and the 6th would be empty)
        // Actually: page 5 returns 1 item but 1 < 1 is false so cursor is not null...
        // Wait no, 1 == limit=1 so cursor is emitted. Then page 6 returns 0 items, cursor=null.
        // So pages = 6.
        assertEquals(6, pages, "5 items at page size 1 = 5 data pages + 1 empty terminal page");
    }

    @Test
    void largeLimitReturnsAllInSinglePage() throws Exception {
        seedDistinctTimestampAlerts(5);

        CursorPage<AlertResponse> page = repository.findAlerts(null, null, 100, null);
        assertEquals(5, page.data().size());
        assertNull(page.nextCursor(), "All items fit on one page");
    }

    // --- Helpers ---

    /**
     * Seeds alerts with distinct timestamps (one per minute) to avoid
     * duplicate timestamp complications in basic tests.
     */
    private void seedDistinctTimestampAlerts(int count) throws Exception {
        for (int i = 0; i < count; i++) {
            int hour = 12 + (i / 60);
            int minute = i % 60;
            repository.save(new SecurityEvent(
                    String.format("2026-01-30T%02d:%02d:00Z", hour, minute),
                    "ep-" + String.format("%03d", i), "process_start",
                    "user-001", "chrome.exe", true,
                    50 + (i % 50), "Alert " + i));
        }
        repository.flush();
    }
}
