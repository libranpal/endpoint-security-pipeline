package com.pipeline.ingest;

import com.pipeline.db.AlertRepository;
import com.pipeline.db.EventRepository;

import java.nio.file.Path;

/**
 * Strategy for how events are read from disk and ingested into the repositories.
 *
 * <ul>
 *   <li>{@link DefaultIngestionMode} — reads a single file serially, preserving timestamp ordering</li>
 *   <li>{@link ParallelIngestionMode} — reads multiple files concurrently via virtual threads,
 *       no ordering guarantee (advanced mode only)</li>
 * </ul>
 */
public interface IngestionMode {

    /**
     * Reads events from the input path and routes them to the appropriate repository.
     *
     * @param input     single file (default) or directory of files (parallel)
     * @param eventRepo repository for non-alert events
     * @param alertRepo repository for alert events
     */
    void execute(Path input, EventRepository eventRepo, AlertRepository alertRepo) throws Exception;
}
