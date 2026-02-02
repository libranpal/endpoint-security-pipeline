package com.pipeline.db;

import com.pipeline.model.SecurityEvent;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;

/**
 * Abstraction over the alert data store. Decouples business logic from the
 * underlying database (MongoDB, Elasticsearch, etc.) following the Dependency
 * Inversion Principle.
 *
 * <p>Implementations handle both write operations (used by the ingestor) and
 * read operations (used by the API query service).
 */
public interface AlertRepository extends AutoCloseable {

    /** Default page size when the client does not specify a limit. */
    int DEFAULT_QUERY_LIMIT = 10;

    // --- Write operations (used by DataIngestor) ---

    /** Buffers an alert event for batch insertion. */
    void save(SecurityEvent event) throws Exception;

    /** Flushes any buffered alerts to the underlying store. */
    void flush() throws Exception;

    /** Creates indexes. Idempotent — safe to call on every run. */
    void initSchema() throws Exception;

    // --- Concurrency support (used by ParallelIngestionMode) ---

    /**
     * Returns a lightweight writer that shares the underlying database connection
     * but has its own batch buffer — safe to use from a dedicated thread without
     * external synchronization.
     *
     * <p>The caller must flush/close the returned writer independently. The
     * returned writer does NOT own the underlying client connection — closing it
     * flushes buffered events but does not tear down the connection pool.
     *
     * <p>Default: returns {@code this} (suitable for single-writer stores like
     * SQLite where thread-local instances don't reduce contention).
     */
    default AlertRepository newThreadLocalWriter() {
        return this;
    }

    // --- Read operations (used by AlertQueryService) ---

    /**
     * Returns a cursor-paginated page of alerts matching the given filters,
     * sorted by timestamp descending with {@code _id} as a tiebreaker.
     *
     * <p>Uses keyset (seek) pagination: the opaque {@code cursor} encodes the
     * position of the last item on the previous page. Pass {@code null} for the
     * first page.
     *
     * @param endpointId filter by endpoint (null = all endpoints)
     * @param minScore   filter by minimum alert score (null = no minimum)
     * @param limit      maximum number of results (0 = use default of 10)
     * @param cursor     opaque cursor from a previous page (null = first page)
     * @return a page of alerts with a {@code nextCursor} for the following page
     */
    CursorPage<AlertResponse> findAlerts(String endpointId, Integer minScore,
                                         int limit, String cursor) throws Exception;
}
