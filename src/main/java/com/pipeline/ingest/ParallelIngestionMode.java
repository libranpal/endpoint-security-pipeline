package com.pipeline.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.db.AlertRepository;
import com.pipeline.db.EventRepository;
import com.pipeline.model.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Parallel ingestion mode — discovers all {@code .jsonl} files in a directory
 * and reads each in its own virtual thread.
 *
 * <p>File I/O and JSON parsing (the expensive work) run concurrently across
 * threads. Both databases use the same thread-local writer pattern:
 *
 * <ul>
 *   <li><b>MongoDB (alerts):</b> Each virtual thread gets its own
 *       {@link AlertRepository} via {@link AlertRepository#newThreadLocalWriter()}.
 *       These share the underlying MongoClient/MongoCollection (thread-safe) but
 *       have independent batch buffers — zero lock contention. MongoDB supports
 *       concurrent writers natively, so each thread's {@code insertMany} executes
 *       independently through the driver's connection pool.</li>
 *
 *   <li><b>SQLite (events):</b> Each virtual thread gets its own
 *       {@link EventRepository} via {@link EventRepository#newThreadLocalWriter()}.
 *       These share the underlying HikariCP DataSource (thread-safe) but have
 *       independent batch buffers — zero Java-level lock contention. SQLite
 *       serializes writes at the file-lock level, but the Java code is lock-free.
 *       With a multi-writer database like PostgreSQL, the same pattern delivers
 *       true parallel writes with no code changes.</li>
 * </ul>
 *
 * <p>No ordering guarantee — timestamps are interleaved across files.
 * The database layer handles ordering at query time.
 */
public class ParallelIngestionMode implements IngestionMode {

    private static final Logger logger = LoggerFactory.getLogger(ParallelIngestionMode.class);

    @Override
    public void execute(Path inputDir, EventRepository eventRepo, AlertRepository alertRepo) throws Exception {
        eventRepo.initSchema();
        alertRepo.initSchema();

        List<Path> files = discoverFiles(inputDir);
        if (files.isEmpty()) {
            logger.warn("No .jsonl files found in {}", inputDir);
            return;
        }

        logger.info("Discovered {} .jsonl files for parallel ingestion", files.size());

        AtomicLong totalEvents = new AtomicLong();
        AtomicLong sqliteCount = new AtomicLong();
        AtomicLong mongoCount = new AtomicLong();
        AtomicLong skipped = new AtomicLong();
        CountDownLatch done = new CountDownLatch(files.size());

        // Track thread-local writers so we can close them after all threads complete.
        // CopyOnWriteArrayList is safe for concurrent adds from virtual threads.
        List<AlertRepository> threadAlertWriters = new CopyOnWriteArrayList<>();
        List<EventRepository> threadEventWriters = new CopyOnWriteArrayList<>();

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (Path file : files) {
                var unused = executor.submit(() -> {
                    // Each thread gets its own ObjectMapper (not thread-safe)
                    ObjectMapper mapper = new ObjectMapper();

                    // Thread-local writers — share underlying infrastructure,
                    // own their batch buffers. Zero lock contention across threads.
                    AlertRepository threadAlertWriter = alertRepo.newThreadLocalWriter();
                    threadAlertWriters.add(threadAlertWriter);

                    EventRepository threadEventWriter = eventRepo.newThreadLocalWriter();
                    threadEventWriters.add(threadEventWriter);

                    try (BufferedReader reader = Files.newBufferedReader(file)) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            totalEvents.incrementAndGet();

                            SecurityEvent event;
                            try {
                                event = mapper.readValue(line, SecurityEvent.class);
                            } catch (Exception e) {
                                logger.warn("Skipping malformed line in {}: {}",
                                        file.getFileName(), e.getMessage());
                                skipped.incrementAndGet();
                                continue;
                            }

                            if (event.isAlert()) {
                                threadAlertWriter.save(event);
                                mongoCount.incrementAndGet();
                            } else {
                                threadEventWriter.save(event);
                                sqliteCount.incrementAndGet();
                            }
                        }
                    } catch (Exception e) {
                        logger.error("Error reading {}: {}", file.getFileName(), e.getMessage());
                    } finally {
                        // Flush this thread's batches before signaling done
                        try {
                            threadAlertWriter.flush();
                        } catch (Exception e) {
                            logger.error("Error flushing alert writer for {}: {}",
                                    file.getFileName(), e.getMessage());
                        }
                        try {
                            threadEventWriter.flush();
                        } catch (Exception e) {
                            logger.error("Error flushing event writer for {}: {}",
                                    file.getFileName(), e.getMessage());
                        }
                        done.countDown();
                    }
                });
            }

            done.await();
        } finally {
            // Close thread-local writers (flushes any stragglers, does NOT close
            // the shared infrastructure — only the parent repos own that).
            // Each close() is individually guarded so one failure doesn't skip the rest.
            for (AlertRepository writer : threadAlertWriters) {
                try {
                    writer.close();
                } catch (Exception e) {
                    logger.error("Error closing thread-local alert writer: {}", e.getMessage());
                }
            }
            for (EventRepository writer : threadEventWriters) {
                try {
                    writer.close();
                } catch (Exception e) {
                    logger.error("Error closing thread-local event writer: {}", e.getMessage());
                }
            }
        }

        logger.info("=== Parallel Ingestion Complete ===");
        logger.info("  Files processed:   {}", files.size());
        logger.info("  Total lines read:  {}", totalEvents.get());
        logger.info("  Events -> SQLite:  {}", sqliteCount.get());
        logger.info("  Alerts -> MongoDB: {}", mongoCount.get());
        if (skipped.get() > 0) {
            logger.info("  Skipped (malformed): {}", skipped.get());
        }
    }

    private List<Path> discoverFiles(Path dir) throws Exception {
        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jsonl")) {
            for (Path file : stream) {
                files.add(file);
            }
        }
        return files;
    }
}
