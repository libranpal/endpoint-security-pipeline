package com.pipeline.db;

import com.pipeline.db.sqlite.SqliteEventRepository;
import com.pipeline.model.SecurityEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sqlite.SQLiteDataSource;

import java.nio.file.Path;
import com.pipeline.db.EventRepository.EventGroup;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SqliteEventRepositoryTest {

    @Test
    void createsSchemaWithExpectedColumnsAndIndexes(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
        }

        // Verify with a separate connection (repo is closed, HikariCP pool released)
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {

            // Verify table exists with expected columns
            ResultSet rs = stmt.executeQuery("PRAGMA table_info(events)");
            var columns = new java.util.ArrayList<String>();
            while (rs.next()) {
                columns.add(rs.getString("name"));
            }
            assertTrue(columns.containsAll(
                    java.util.List.of("id", "timestamp", "endpoint_id", "event_type", "user_id", "process_name")));

            // No alert columns in relational store
            assertFalse(columns.contains("alert_score"));
            assertFalse(columns.contains("alert_reason"));
            assertFalse(columns.contains("is_alert"));

            // Verify indexes exist
            rs = stmt.executeQuery("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'");
            var indexes = new java.util.ArrayList<String>();
            while (rs.next()) {
                indexes.add(rs.getString("name"));
            }
            assertTrue(indexes.contains("idx_events_endpoint_id"));
            assertTrue(indexes.contains("idx_events_timestamp"));
        }
    }

    @Test
    void insertsNonAlertEventsInBatch(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            for (int i = 0; i < 10; i++) {
                repo.save(normalEvent("ep-" + i));
            }
        }

        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(10, rs.getInt(1));
        }
    }

    @Test
    void flushesBatchAtThreshold(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();
        int batchSize = 5;

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, batchSize)) {
            repo.initSchema();
            // Add exactly batchSize events — should auto-flush
            for (int i = 0; i < batchSize; i++) {
                repo.save(normalEvent("ep-" + i));
            }

            // Verify data is already written (flushed at threshold) using a separate connection
            SQLiteDataSource ds = new SQLiteDataSource();
            ds.setUrl("jdbc:sqlite:" + dbPath);

            try (Connection conn = ds.getConnection();
                 Statement stmt = conn.createStatement()) {
                ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
                rs.next();
                assertEquals(batchSize, rs.getInt(1));
            }
        }
    }

    @Test
    void flushesRemainingEventsOnClose(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            // Add fewer than batchSize — only flushed on close
            repo.save(normalEvent("ep-001"));
            repo.save(normalEvent("ep-002"));
        }

        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(2, rs.getInt(1));
        }
    }

    @Test
    void preservesAllFieldsOnInsert(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();
        String timestamp = Instant.now().toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            repo.save(new SecurityEvent(
                    timestamp, "ep-abc", "file_access",
                    "user-42", "chrome.exe", false, null, null));
        }

        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT * FROM events WHERE id = 1");
            assertTrue(rs.next());
            assertEquals(timestamp, rs.getString("timestamp"));
            assertEquals("ep-abc", rs.getString("endpoint_id"));
            assertEquals("file_access", rs.getString("event_type"));
            assertEquals("user-42", rs.getString("user_id"));
            assertEquals("chrome.exe", rs.getString("process_name"));
        }
    }

    @Test
    void queryByEndpointIdUsesIndex(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            for (int i = 0; i < 50; i++) {
                repo.save(normalEvent("ep-target"));
                repo.save(normalEvent("ep-other"));
            }
        }

        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            // Verify query by endpoint_id returns correct count
            ResultSet rs = stmt.executeQuery(
                    "SELECT COUNT(*) FROM events WHERE endpoint_id = 'ep-target'");
            rs.next();
            assertEquals(50, rs.getInt(1));

            // Verify EXPLAIN shows index usage
            rs = stmt.executeQuery(
                    "EXPLAIN QUERY PLAN SELECT * FROM events WHERE endpoint_id = 'ep-target'");
            rs.next();
            String plan = rs.getString("detail");
            assertTrue(plan.contains("idx_events_endpoint_id"),
                    "Expected index usage, got: " + plan);
        }
    }

    @Test
    void idempotentOnReRun(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        // First run
        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            repo.save(normalEvent("ep-001"));
        }

        // Second run — should drop and recreate, not duplicate
        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            repo.save(normalEvent("ep-002"));
        }

        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(1, rs.getInt(1), "Re-run should produce clean state, not duplicates");
        }
    }

    // --- Read operation tests ---

    @Test
    void getEventGroupsReturnsGroupedCounts(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            for (int i = 0; i < 10; i++) {
                repo.save(new SecurityEvent(Instant.now().toString(), "ep-001", "process_start",
                        "user-001", "chrome.exe", false, null, null));
            }
            for (int i = 0; i < 3; i++) {
                repo.save(new SecurityEvent(Instant.now().toString(), "ep-001", "file_access",
                        "user-001", "notepad.exe", false, null, null));
            }
            repo.flush();

            List<EventGroup> groups = repo.getEventGroups("ep-001");
            assertEquals(2, groups.size());

            long total = groups.stream().mapToLong(EventGroup::count).sum();
            assertEquals(13, total);
        }
    }

    @Test
    void getEventGroupsReturnsEmptyForUnknownEndpoint(@TempDir Path tempDir) throws Exception {
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository repo = new SqliteEventRepository(dbPath, 100)) {
            repo.initSchema();
            repo.save(normalEvent("ep-001"));
            repo.flush();

            List<EventGroup> groups = repo.getEventGroups("ep-nonexistent");
            assertTrue(groups.isEmpty());
        }
    }

    // --- Helpers ---

    private SecurityEvent normalEvent(String endpointId) {
        return new SecurityEvent(
                Instant.now().toString(), endpointId, "process_start",
                "user-001", "chrome.exe", false, null, null);
    }
}
