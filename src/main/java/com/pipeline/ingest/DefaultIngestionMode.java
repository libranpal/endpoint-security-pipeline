package com.pipeline.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.db.AlertRepository;
import com.pipeline.db.EventRepository;
import com.pipeline.model.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Serial ingestion mode — reads a single JSONL file line by line, preserving
 * timestamp ordering. Events are routed to the appropriate repository:
 * alerts to MongoDB, non-alerts to SQLite.
 */
public class DefaultIngestionMode implements IngestionMode {

    private static final Logger logger = LoggerFactory.getLogger(DefaultIngestionMode.class);

    @Override
    public void execute(Path input, EventRepository eventRepo, AlertRepository alertRepo) throws Exception {
        eventRepo.initSchema();
        alertRepo.initSchema();

        ObjectMapper mapper = new ObjectMapper();
        long totalEvents = 0;
        long sqliteCount = 0;
        long mongoCount = 0;
        long skipped = 0;

        // Single-threaded to maintain event ordering by timestamp.
        // In the real world, we would write to a Kinesis stream to come off as
        // quickly as possible, but for this exercise we write directly to the repos.
        try {
            try (BufferedReader reader = Files.newBufferedReader(input)) {
                String line;
                while ((line = reader.readLine()) != null) {
                    totalEvents++;

                    SecurityEvent event;
                    try {
                        event = mapper.readValue(line, SecurityEvent.class);
                    } catch (Exception e) {
                        logger.warn("Skipping malformed line {}: {}", totalEvents, e.getMessage());
                        skipped++;
                        continue;
                    }

                    if (event.isAlert()) {
                        alertRepo.save(event);
                        mongoCount++;
                    } else {
                        eventRepo.save(event);
                        sqliteCount++;
                    }
                }
            }
        } finally {
            // Nested finally ensures both repos flush even if one throws.
            try {
                eventRepo.flush();
            } finally {
                alertRepo.flush();
            }
        }

        logger.info("=== Ingestion Complete ===");
        logger.info("  Total lines read: {}", totalEvents);
        logger.info("  Events -> SQLite:  {}", sqliteCount);
        logger.info("  Alerts -> MongoDB: {}", mongoCount);
        if (skipped > 0) {
            logger.info("  Skipped (malformed): {}", skipped);
        }
    }
}
