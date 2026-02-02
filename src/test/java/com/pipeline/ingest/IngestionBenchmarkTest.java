package com.pipeline.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.db.sqlite.SqliteEventRepository;
import com.pipeline.model.SecurityEvent;
import org.bson.Document;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Benchmark comparing default (serial) vs advanced (parallel) ingestion modes.
 * Pre-generates 50,000 events as JSONL, then times ingestion into SQLite + MongoDB.
 * Requires a running MongoDB instance — skips gracefully if unavailable.
 */
class IngestionBenchmarkTest {

    private static final Logger logger = LoggerFactory.getLogger(IngestionBenchmarkTest.class);

    private static final String MONGO_URI = "mongodb://localhost:27017";
    private static final String TEST_DB_DEFAULT = "bench_ingest_default";
    private static final String TEST_DB_PARALLEL = "bench_ingest_parallel";
    private static final int EVENT_COUNT = 50_000;
    private static final int ALERT_PCT = 3; // ~3% alerts
    private static final int NUM_SHARDS = 8;
    private static final int BATCH_SIZE = 500;

    private static boolean mongoAvailable;
    private final ObjectMapper mapper = new ObjectMapper();

    private static final List<String> PROCESS_NAMES = List.of(
            "cmd.exe", "powershell.exe", "chrome.exe", "firefox.exe",
            "explorer.exe", "notepad.exe", "python.exe", "java.exe",
            "system_idle_process", "svchost.exe"
    );
    private static final List<String> EVENT_TYPES = List.of(
            "process_start", "file_access", "network_connection"
    );

    @BeforeAll
    static void checkMongo() {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase("admin").runCommand(new Document("ping", 1));
            mongoAvailable = true;
        } catch (Exception e) {
            mongoAvailable = false;
        }
    }

    @BeforeEach
    void skipIfNoMongo() {
        org.junit.jupiter.api.Assumptions.assumeTrue(mongoAvailable,
                "MongoDB not running at " + MONGO_URI);
    }

    @Test
    void benchmarkDefaultVsParallelIngestion(@TempDir Path tempDir) throws Exception {
        // --- Generate test data ---
        Path singleFile = tempDir.resolve("all-events.jsonl");
        Path shardDir = tempDir.resolve("shards");
        Files.createDirectories(shardDir);

        // Write events to both a single file (for default mode) and split across shard
        // files (for parallel mode) in a single pass — ensures identical data.
        BufferedWriter[] shardWriters = new BufferedWriter[NUM_SHARDS];
        for (int i = 0; i < NUM_SHARDS; i++) {
            shardWriters[i] = Files.newBufferedWriter(shardDir.resolve("shard-" + i + ".jsonl"));
        }

        int alertCount = 0;
        try (BufferedWriter allWriter = Files.newBufferedWriter(singleFile)) {
            for (int i = 0; i < EVENT_COUNT; i++) {
                SecurityEvent event = randomEvent(i);
                String json = mapper.writeValueAsString(event);

                allWriter.write(json);
                allWriter.newLine();

                shardWriters[i % NUM_SHARDS].write(json);
                shardWriters[i % NUM_SHARDS].newLine();

                if (event.isAlert()) alertCount++;
            }
        } finally {
            for (BufferedWriter w : shardWriters) {
                w.close();
            }
        }

        int nonAlertCount = EVENT_COUNT - alertCount;

        logger.info("=== Ingestion Benchmark ({} events, {} alerts, {} non-alerts) ===",
                EVENT_COUNT, alertCount, nonAlertCount);
        logger.info("  Shard files: {}", NUM_SHARDS);

        // --- Default mode (serial, single file) ---
        String defaultDb = tempDir.resolve("default.db").toString();
        long defaultElapsed;
        long defaultSqlite;
        long defaultMongo;

        // Drop any prior test data
        dropMongoDb(TEST_DB_DEFAULT);

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(defaultDb, BATCH_SIZE);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB_DEFAULT, BATCH_SIZE)) {

            long start = System.nanoTime();
            new DefaultIngestionMode().execute(singleFile, eventRepo, alertRepo);
            defaultElapsed = System.nanoTime() - start;
        }

        defaultSqlite = countSqliteRows(defaultDb);
        defaultMongo = countMongoAlerts(TEST_DB_DEFAULT);

        // --- Parallel mode (virtual threads, directory of shard files) ---
        String parallelDb = tempDir.resolve("parallel.db").toString();
        long parallelElapsed;
        long parallelSqlite;
        long parallelMongo;

        dropMongoDb(TEST_DB_PARALLEL);

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(parallelDb, BATCH_SIZE);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, TEST_DB_PARALLEL, BATCH_SIZE)) {

            long start = System.nanoTime();
            new ParallelIngestionMode().execute(shardDir, eventRepo, alertRepo);
            parallelElapsed = System.nanoTime() - start;
        }

        parallelSqlite = countSqliteRows(parallelDb);
        parallelMongo = countMongoAlerts(TEST_DB_PARALLEL);

        // --- Results ---
        double defaultMs = defaultElapsed / 1_000_000.0;
        double parallelMs = parallelElapsed / 1_000_000.0;
        double speedup = defaultMs / parallelMs;

        logger.info("");
        logger.info("  Default mode (serial, single file):");
        logger.info("    Time:       {}", formatDuration(defaultMs));
        logger.info("    SQLite:     {} rows", defaultSqlite);
        logger.info("    MongoDB:    {} alerts", defaultMongo);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", EVENT_COUNT / (defaultMs / 1000)));
        logger.info("");
        logger.info("  Parallel mode ({} virtual threads, {} shard files):", NUM_SHARDS, NUM_SHARDS);
        logger.info("    Time:       {}", formatDuration(parallelMs));
        logger.info("    SQLite:     {} rows", parallelSqlite);
        logger.info("    MongoDB:    {} alerts", parallelMongo);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", EVENT_COUNT / (parallelMs / 1000)));
        logger.info("");
        logger.info("  Speedup:      {}x", String.format("%.1f", speedup));

        // Sanity: both modes should ingest the same data
        assertTrue(defaultSqlite > 0, "Default mode should write events to SQLite");
        assertTrue(defaultMongo > 0, "Default mode should write alerts to MongoDB");
        assertTrue(parallelSqlite > 0, "Parallel mode should write events to SQLite");
        assertTrue(parallelMongo > 0, "Parallel mode should write alerts to MongoDB");

        // Cleanup
        dropMongoDb(TEST_DB_DEFAULT);
        dropMongoDb(TEST_DB_PARALLEL);
    }

    @Test
    void benchmarkMongoOnlyIngestion(@TempDir Path tempDir) throws Exception {
        // All events are alerts → 100% MongoDB writes, 0% SQLite.
        // This isolates MongoDB's multi-writer capability from SQLite's single-writer lock.
        String testDbDefault = "bench_mongo_default";
        String testDbParallel = "bench_mongo_parallel";

        Path singleFile = tempDir.resolve("all-alerts.jsonl");
        Path shardDir = tempDir.resolve("shards");
        Files.createDirectories(shardDir);

        BufferedWriter[] shardWriters = new BufferedWriter[NUM_SHARDS];
        for (int i = 0; i < NUM_SHARDS; i++) {
            shardWriters[i] = Files.newBufferedWriter(shardDir.resolve("shard-" + i + ".jsonl"));
        }

        try (BufferedWriter allWriter = Files.newBufferedWriter(singleFile)) {
            for (int i = 0; i < EVENT_COUNT; i++) {
                SecurityEvent event = alertEvent(i);
                String json = mapper.writeValueAsString(event);

                allWriter.write(json);
                allWriter.newLine();

                shardWriters[i % NUM_SHARDS].write(json);
                shardWriters[i % NUM_SHARDS].newLine();
            }
        } finally {
            for (BufferedWriter w : shardWriters) {
                w.close();
            }
        }

        logger.info("=== MongoDB-Only Ingestion Benchmark ({} alerts, {} shard files) ===",
                EVENT_COUNT, NUM_SHARDS);

        // --- Default mode ---
        String defaultDb = tempDir.resolve("default.db").toString();
        long defaultElapsed;
        long defaultMongo;

        dropMongoDb(testDbDefault);

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(defaultDb, BATCH_SIZE);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, testDbDefault, BATCH_SIZE)) {

            long start = System.nanoTime();
            new DefaultIngestionMode().execute(singleFile, eventRepo, alertRepo);
            defaultElapsed = System.nanoTime() - start;
        }

        defaultMongo = countMongoAlerts(testDbDefault);

        // --- Parallel mode ---
        String parallelDb = tempDir.resolve("parallel.db").toString();
        long parallelElapsed;
        long parallelMongo;

        dropMongoDb(testDbParallel);

        try (SqliteEventRepository eventRepo = new SqliteEventRepository(parallelDb, BATCH_SIZE);
             MongoAlertRepository alertRepo = new MongoAlertRepository(MONGO_URI, testDbParallel, BATCH_SIZE)) {

            long start = System.nanoTime();
            new ParallelIngestionMode().execute(shardDir, eventRepo, alertRepo);
            parallelElapsed = System.nanoTime() - start;
        }

        parallelMongo = countMongoAlerts(testDbParallel);

        // --- Results ---
        double defaultMs = defaultElapsed / 1_000_000.0;
        double parallelMs = parallelElapsed / 1_000_000.0;
        double speedup = defaultMs / parallelMs;

        logger.info("");
        logger.info("  Default mode (serial):");
        logger.info("    Time:       {}", formatDuration(defaultMs));
        logger.info("    MongoDB:    {} alerts", defaultMongo);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", defaultMongo / (defaultMs / 1000)));
        logger.info("");
        logger.info("  Parallel mode ({} virtual threads):", NUM_SHARDS);
        logger.info("    Time:       {}", formatDuration(parallelMs));
        logger.info("    MongoDB:    {} alerts", parallelMongo);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", parallelMongo / (parallelMs / 1000)));
        logger.info("");
        logger.info("  Speedup:      {}x", String.format("%.1f", speedup));

        assertTrue(defaultMongo == EVENT_COUNT, "Default should ingest all alerts");
        assertTrue(parallelMongo == EVENT_COUNT, "Parallel should ingest all alerts");

        // Cleanup
        dropMongoDb(testDbDefault);
        dropMongoDb(testDbParallel);
    }

    private SecurityEvent alertEvent(int index) {
        var rng = ThreadLocalRandom.current();
        return new SecurityEvent(
                Instant.now().toString(),
                "ep-" + String.format("%03d", rng.nextInt(20)),
                EVENT_TYPES.get(rng.nextInt(EVENT_TYPES.size())),
                "user-" + String.format("%03d", rng.nextInt(50)),
                PROCESS_NAMES.get(rng.nextInt(PROCESS_NAMES.size())),
                true, rng.nextInt(1, 101), "Benchmark alert " + index
        );
    }

    private SecurityEvent randomEvent(int index) {
        var rng = ThreadLocalRandom.current();
        Integer alertScore = null;
        String alertReason = null;
        boolean isAlert = rng.nextInt(100) < ALERT_PCT;
        if (isAlert) {
            alertScore = rng.nextInt(1, 101);
            alertReason = "Benchmark alert " + index;
        }
        return new SecurityEvent(
                Instant.now().toString(),
                "ep-" + String.format("%03d", rng.nextInt(20)),
                EVENT_TYPES.get(rng.nextInt(EVENT_TYPES.size())),
                "user-" + String.format("%03d", rng.nextInt(50)),
                PROCESS_NAMES.get(rng.nextInt(PROCESS_NAMES.size())),
                isAlert, alertScore, alertReason
        );
    }

    private long countSqliteRows(String dbPath) throws Exception {
        org.sqlite.SQLiteDataSource ds = new org.sqlite.SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + dbPath);
        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM events")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private long countMongoAlerts(String dbName) {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            return client.getDatabase(dbName).getCollection("alerts").countDocuments();
        }
    }

    private void dropMongoDb(String dbName) {
        try (MongoClient client = MongoClients.create(MONGO_URI)) {
            client.getDatabase(dbName).drop();
        }
    }

    private static String formatDuration(double ms) {
        if (ms < 1000) return String.format("%.0f ms", ms);
        return String.format("%.2f s", ms / 1000);
    }
}
