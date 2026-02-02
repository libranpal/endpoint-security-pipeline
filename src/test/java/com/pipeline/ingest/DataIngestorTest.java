package com.pipeline.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.pipeline.model.SecurityEvent;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.db.sqlite.SqliteEventRepository;
import org.bson.Document;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sqlite.SQLiteDataSource;

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end tests for DataIngestor. Requires a running MongoDB instance.
 */
class DataIngestorTest {

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB = "pipeline_test_ingestor";
    private static boolean mongoAvailable;
    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeAll
    static void checkMongoAvailability() {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(TEST_DB).runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
            System.err.println("MongoDB not available — skipping DataIngestor tests");
        }
    }

    @BeforeEach
    void skipIfMongoUnavailable() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);
    }

    @Test
    void routesNonAlertEventsToSqliteAndAlertsToMongo(@TempDir Path tempDir) throws Exception {
        Path jsonlFile = tempDir.resolve("events.jsonl");
        String dbPath = tempDir.resolve("test.db").toString();

        // Write a mix of alert and non-alert events
        try (BufferedWriter writer = Files.newBufferedWriter(jsonlFile)) {
            for (int i = 0; i < 10; i++) {
                writer.write(mapper.writeValueAsString(normalEvent("ep-" + i)));
                writer.newLine();
            }
            for (int i = 0; i < 3; i++) {
                writer.write(mapper.writeValueAsString(alertEvent("ep-alert-" + i, 80 + i)));
                writer.newLine();
            }
        }

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(dbPath, 500);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB, 500)) {

            new DefaultIngestionMode().execute(jsonlFile, eventRepo, alertRepo);
        }

        // Verify SQLite has only non-alert events
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(10, rs.getInt(1));
        }

        // Verify MongoDB has only alert events
        try (MongoClient verifyClient = MongoClients.create(MONGO_URI)) {
            long alertCount = verifyClient.getDatabase(TEST_DB)
                    .getCollection("alerts").countDocuments();
            assertEquals(3, alertCount);
        }
    }

    @Test
    void handlesEmptyFile(@TempDir Path tempDir) throws Exception {
        Path jsonlFile = tempDir.resolve("empty.jsonl");
        Files.createFile(jsonlFile);
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(dbPath, 500);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB, 500)) {

            // Should not throw
            assertDoesNotThrow(() -> new DefaultIngestionMode().execute(jsonlFile, eventRepo, alertRepo));
        }

        // Verify SQLite has no events
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(0, rs.getInt(1));
        }
    }

    @Test
    void skipsMalformedLines(@TempDir Path tempDir) throws Exception {
        Path jsonlFile = tempDir.resolve("events.jsonl");
        String dbPath = tempDir.resolve("test.db").toString();

        try (BufferedWriter writer = Files.newBufferedWriter(jsonlFile)) {
            writer.write(mapper.writeValueAsString(normalEvent("ep-valid")));
            writer.newLine();
            writer.write("this is not valid json");
            writer.newLine();
            writer.write(mapper.writeValueAsString(normalEvent("ep-also-valid")));
            writer.newLine();
        }

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(dbPath, 500);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB, 500)) {

            new DefaultIngestionMode().execute(jsonlFile, eventRepo, alertRepo);
        }

        // Verify SQLite has the valid events, skipped the malformed one
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(2, rs.getInt(1), "Should have skipped malformed line");
        }
    }

    // --- Parallel ingestion tests ---

    @Test
    void parallelModeIngestsAllFilesInDirectory(@TempDir Path tempDir) throws Exception {
        Path inputDir = tempDir.resolve("input");
        Files.createDirectories(inputDir);
        String dbPath = tempDir.resolve("test.db").toString();

        // Create 3 files with a mix of events
        for (int f = 0; f < 3; f++) {
            Path file = inputDir.resolve("shard-" + f + ".jsonl");
            try (BufferedWriter writer = Files.newBufferedWriter(file)) {
                for (int i = 0; i < 5; i++) {
                    writer.write(mapper.writeValueAsString(normalEvent("ep-" + f + "-" + i)));
                    writer.newLine();
                }
                writer.write(mapper.writeValueAsString(alertEvent("ep-alert-" + f, 80)));
                writer.newLine();
            }
        }

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(dbPath, 500);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB, 500)) {

            new ParallelIngestionMode().execute(inputDir, eventRepo, alertRepo);
        }

        // 3 files × 5 normal events = 15
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);

        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events");
            rs.next();
            assertEquals(15, rs.getInt(1));
        }

        // 3 files × 1 alert = 3
        try (MongoClient verifyClient = MongoClients.create(MONGO_URI)) {
            long alertCount = verifyClient.getDatabase(TEST_DB)
                    .getCollection("alerts").countDocuments();
            assertEquals(3, alertCount);
        }
    }

    @Test
    void parallelModeHandlesEmptyDirectory(@TempDir Path tempDir) throws Exception {
        Path inputDir = tempDir.resolve("empty-input");
        Files.createDirectories(inputDir);
        String dbPath = tempDir.resolve("test.db").toString();

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(dbPath, 500);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB, 500)) {

            assertDoesNotThrow(() -> new ParallelIngestionMode().execute(inputDir, eventRepo, alertRepo));
        }
    }

    private SecurityEvent normalEvent(String endpointId) {
        return new SecurityEvent(
                Instant.now().toString(), endpointId, "process_start",
                "user-001", "chrome.exe", false, null, null);
    }

    private SecurityEvent alertEvent(String endpointId, int score) {
        return new SecurityEvent(
                Instant.now().toString(), endpointId, "process_start",
                "user-001", "powershell.exe", true, score, "Test alert");
    }
}
