package com.pipeline.db;

import com.pipeline.db.mongo.MongoAlertRepository;
import com.pipeline.db.sqlite.SqliteEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Creates and manages the lifecycle of all repository instances.
 *
 * <p>Each repository owns its own connection resources (HikariCP DataSource,
 * MongoClient) and closes them when {@link AutoCloseable#close()} is called.
 * This factory is the single place where database-specific implementations are
 * selected. All other code (services, ingestors, API handlers) depend only
 * on the {@link EventRepository} and {@link AlertRepository} interfaces.
 * To swap databases (e.g., PostgreSQL instead of SQLite), change only this class.
 */
public class RepositoryFactory implements AutoCloseable {

    private static final Logger logger = LoggerFactory.getLogger(RepositoryFactory.class);

    private final EventRepository eventRepository;
    private final AlertRepository alertRepository;

    /**
     * @param sqlitePath path to the SQLite database file
     * @param mongoUri   MongoDB connection URI
     * @param mongoDb    MongoDB database name
     * @param batchSize  batch size for write operations (0 = no batching, used by API server)
     */
    public RepositoryFactory(String sqlitePath, String mongoUri, String mongoDb, int batchSize) {
        this.eventRepository = new SqliteEventRepository(sqlitePath, batchSize);
        this.alertRepository = new MongoAlertRepository(mongoUri, mongoDb, batchSize);
    }

    /** Returns the event repository (SQLite-backed). */
    public EventRepository eventRepository() {
        return eventRepository;
    }

    /** Returns the alert repository (MongoDB-backed). */
    public AlertRepository alertRepository() {
        return alertRepository;
    }

    @Override
    public void close() {
        try {
            eventRepository.close();
        } catch (Exception e) {
            logger.error("Error closing event repository: {}", e.getMessage());
        }
        try {
            alertRepository.close();
        } catch (Exception e) {
            logger.error("Error closing alert repository: {}", e.getMessage());
        }
    }
}
