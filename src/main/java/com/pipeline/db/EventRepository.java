package com.pipeline.db;

import com.pipeline.model.SecurityEvent;

import java.util.List;

/**
 * Abstraction over the event data store. Decouples business logic from the
 * underlying database (SQLite, PostgreSQL, etc.) following the Dependency
 * Inversion Principle.
 *
 * <p>Implementations handle both write operations (used by the ingestor) and
 * read operations (used by the API query service).
 */
public interface EventRepository extends AutoCloseable {

    /** A single row from the cross-grouped summary query. */
    record EventGroup(String eventType, String processName, long count) {}

    // --- Write operations (used by DataIngestor) ---

    /** Buffers an event for batch insertion. */
    void save(SecurityEvent event) throws Exception;

    /** Flushes any buffered events to the underlying store. */
    void flush() throws Exception;

    /** Creates tables and indexes. Idempotent — safe to call on every run. */
    void initSchema() throws Exception;

    // --- Concurrency support (used by ParallelIngestionMode) ---

    /**
     * Returns a lightweight writer that shares the underlying database connection
     * pool but has its own batch buffer — safe to use from a dedicated thread
     * without external synchronization.
     *
     * <p>The caller must flush/close the returned writer independently. The
     * returned writer does NOT own the underlying connection pool — closing it
     * flushes buffered events but does not tear down the pool.
     */
    EventRepository newThreadLocalWriter();

    // --- Read operations (used by EventService) ---

    /** Returns event counts grouped by event_type and process_name for the given endpoint. */
    List<EventGroup> getEventGroups(String endpointId) throws Exception;
}
