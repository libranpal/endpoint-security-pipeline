package com.pipeline.db.sqlite;

import com.pipeline.db.EventRepository;
import com.pipeline.model.SecurityEvent;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * SQLite implementation of {@link EventRepository}.
 *
 * <p>Owns its {@link HikariDataSource} — creates it from a file path and closes
 * it when the repository is closed. The pool is sized to
 * {@code Runtime.availableProcessors()} — the number of CPU cores bounds the
 * useful concurrency for database operations. Virtual threads are unbounded
 * (one per input file), but the pool acts as a natural throttle: when a virtual
 * thread calls {@code flush()} and all connections are busy, it parks cheaply
 * (unmounts from its carrier thread) until a connection is returned. The carrier
 * is free to run other virtual threads doing file I/O and JSON parsing in the
 * meantime. This decouples the I/O-bound read layer (unbounded virtual threads)
 * from the database-bound write layer (bounded by cores). With PostgreSQL the
 * same pool sizing delivers true parallel writes.
 *
 * <p>Batch writes borrow a connection from the pool for the duration of a single
 * flush (one transaction), then return it. This avoids holding a connection
 * between save() calls.
 *
 * <h3>Thread safety</h3>
 *
 * <p>A single instance is NOT thread-safe — the batch buffer is an ArrayList.
 * For concurrent ingestion, call {@link #newThreadLocalWriter()} to obtain a
 * lightweight per-thread writer that shares the underlying {@link HikariDataSource}
 * (which IS thread-safe) but has its own batch buffer. This gives zero Java-level
 * lock contention: each virtual thread writes to its own ArrayList, and flushes
 * borrow a connection from the pool independently. SQLite serializes the actual
 * writes at the file-lock level, but the Java code is lock-free.
 *
 * <p>This matches the same pattern used by
 * {@link com.pipeline.db.mongo.MongoAlertRepository} — the batch is effectively
 * thread-local, while the shared infrastructure (DataSource / MongoCollection)
 * handles its own thread safety internally.
 *
 * <h3>Virtual thread pinning</h3>
 *
 * <p>This implementation assumes HikariCP does not use {@code synchronized}
 * blocks on hot paths (connection checkout/return), so virtual threads will
 * not pin their carrier threads while waiting for pool connections. HikariCP
 * uses {@code java.util.concurrent} locks internally, which is safe. On
 * Java 23+ (JEP 491) pinning on {@code synchronized} is fixed entirely, so
 * this assumption becomes irrelevant.
 */
public class SqliteEventRepository implements EventRepository {

    private static final String INSERT_SQL =
            "INSERT INTO events (timestamp, endpoint_id, event_type, user_id, process_name) VALUES (?, ?, ?, ?, ?)";

    private final HikariDataSource dataSource;
    private final boolean ownsDataSource;
    private final int batchSize;
    private final List<SecurityEvent> batch;

    // Pool size = available processors. The pool acts as a natural throttle:
    // database writes are bounded by what the server can handle (proportional
    // to CPU cores), while unlimited virtual threads handle file I/O and JSON
    // parsing concurrently. When a virtual thread calls flush() and the pool
    // is full, it parks cheaply (unmounts from its carrier) until a connection
    // is returned — the carrier runs other virtual threads in the meantime.
    // This follows the HikariCP recommendation of cores * 2 as an upper bound.
    private static final int POOL_SIZE = Runtime.getRuntime().availableProcessors();

    // SQLite busy timeout in milliseconds. When another thread holds the write lock,
    // the driver retries for this duration before throwing SQLITE_BUSY. Without this,
    // concurrent flushes from parallel virtual threads fail immediately.
    private static final int BUSY_TIMEOUT_MS = 30_000;

    public SqliteEventRepository(String sqlitePath, int batchSize) {
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl("jdbc:sqlite:" + sqlitePath + "?busy_timeout=" + BUSY_TIMEOUT_MS);
        config.setMaximumPoolSize(POOL_SIZE);
        this.dataSource = new HikariDataSource(config);
        this.ownsDataSource = true;
        this.batchSize = batchSize;
        this.batch = new ArrayList<>(batchSize);
    }

    /**
     * Internal constructor for thread-local writers. Shares the parent's
     * HikariDataSource (thread-safe) but has its own batch buffer (not shared).
     * Does NOT own the DataSource — close() flushes but skips pool teardown.
     */
    private SqliteEventRepository(HikariDataSource dataSource, int batchSize) {
        this.dataSource = dataSource;
        this.ownsDataSource = false;
        this.batchSize = batchSize;
        this.batch = new ArrayList<>(batchSize);
    }

    /**
     * Returns a lightweight writer that shares this repo's HikariDataSource but
     * has its own batch buffer. Safe to use from a dedicated virtual thread
     * without any external synchronization — zero lock contention.
     *
     * <p>The caller must flush/close the returned writer when done. Closing it
     * flushes remaining events but does NOT close the shared DataSource.
     */
    @Override
    public EventRepository newThreadLocalWriter() {
        return new SqliteEventRepository(this.dataSource, this.batchSize);
    }

    @Override
    public void initSchema() throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement()) {
            // Drop for idempotency so re-runs produce a clean state.
            // In production, we'd use upserts or handle existing data per retention policies.
            stmt.execute("DROP TABLE IF EXISTS events");

            // AUTOINCREMENT has slight overhead vs plain INTEGER PRIMARY KEY (extra sqlite_sequence lookup),
            // but guarantees monotonically increasing IDs that never reuse deleted row IDs —
            // preferable for a security event audit trail.
            stmt.execute("""
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    process_name TEXT NOT NULL
                )
                """);

            // SQLite uses B-tree indexes by default (the only index type it supports).
            // Both indexes are required per the assessment: "Ensure the schema is
            // optimized for querying by endpoint_id and timestamp."
            stmt.execute("CREATE INDEX idx_events_endpoint_id ON events(endpoint_id)");
            stmt.execute("CREATE INDEX idx_events_timestamp ON events(timestamp)");
        }
    }

    @Override
    public void save(SecurityEvent event) throws SQLException {
        batch.add(event);
        if (batch.size() >= batchSize) {
            flush();
        }
    }

    @Override
    public void flush() throws SQLException {
        if (batch.isEmpty()) return;

        try (Connection conn = dataSource.getConnection()) {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement(INSERT_SQL)) {
                for (SecurityEvent event : batch) {
                    ps.setString(1, event.timestamp());
                    ps.setString(2, event.endpointId());
                    ps.setString(3, event.eventType());
                    ps.setString(4, event.userId());
                    ps.setString(5, event.processName());
                    ps.addBatch();
                }
                ps.executeBatch();
                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
            batch.clear();
        }
    }

    // --- Read operations ---

    @Override
    public List<EventGroup> getEventGroups(String endpointId) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT event_type, process_name, COUNT(*) AS cnt FROM events " +
                     "WHERE endpoint_id = ? GROUP BY event_type, process_name")) {
            ps.setString(1, endpointId);
            ResultSet rs = ps.executeQuery();

            List<EventGroup> groups = new ArrayList<>();
            while (rs.next()) {
                groups.add(new EventGroup(
                        rs.getString("event_type"),
                        rs.getString("process_name"),
                        rs.getLong("cnt")));
            }
            return groups;
        }
    }

    @Override
    public void close() throws SQLException {
        flush();
        if (ownsDataSource) {
            dataSource.close();
        }
    }
}
