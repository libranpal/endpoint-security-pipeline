package com.pipeline.writer;

import com.pipeline.model.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * High-throughput event writer that distributes writes across N shard files.
 * Each shard rotates through segment files; a background compactor merges
 * completed segments. Designed for use with parallel threads — each thread
 * gets its own {@link ShardWriter} via {@link #shardWriter(int)}.
 *
 * <p>The write path mirrors an LSM (Log-Structured Merge) tree: events are
 * appended sequentially to per-shard segment files (the "memtable flush"
 * analog), and the background compactor merges completed segments into larger
 * compacted files (the "compaction" step). This achieves high write throughput
 * because sequential appends avoid random I/O, and compaction runs
 * asynchronously without blocking writers.
 *
 * <p>This also simulates a Kinesis-like architecture where multiple producers
 * write to independent shards. Timestamps are NOT globally ordered across
 * shards — the database layer handles ordering at query time.
 */
public class ShardedEventWriter implements EventWriter {

    private static final Logger logger = LoggerFactory.getLogger(ShardedEventWriter.class);
    private static final long COMPACTOR_INTERVAL_MS = 2000;

    private final Path outputDir;
    private final int eventsPerSegment;
    private final int compactThreshold;
    private final ShardWriter[] shards;
    private final ConcurrentLinkedQueue<Path> completedSegments = new ConcurrentLinkedQueue<>();
    private final AtomicInteger compactedCounter = new AtomicInteger(0);
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final Thread compactorThread;

    public ShardedEventWriter(Path outputDir, int numShards, int eventsPerSegment,
                              int compactThreshold) throws IOException {
        this.outputDir = outputDir;
        this.eventsPerSegment = eventsPerSegment;
        this.compactThreshold = compactThreshold;

        Files.createDirectories(outputDir);

        this.shards = new ShardWriter[numShards];
        for (int i = 0; i < numShards; i++) {
            shards[i] = new ShardWriter(i);
        }

        this.compactorThread = Thread.ofVirtual().name("compactor").start(this::runCompactor);
    }

    /**
     * Returns the per-shard writer for the given shard ID. Each virtual thread
     * should call this once and write to its own shard exclusively.
     */
    public EventWriter shardWriter(int shardId) {
        return shards[shardId];
    }

    /**
     * Writes an event by round-robining across shards based on thread ID.
     * Callers that need affinity to a specific shard should use
     * {@link #shardWriter(int)} instead for better locality.
     */
    @Override
    public void write(SecurityEvent event) throws IOException {
        // Fallback: round-robin by thread ID
        int shard = (int) (Thread.currentThread().threadId() % shards.length);
        shards[shard].write(event);
    }

    @Override
    public void flush() throws IOException {
        for (ShardWriter shard : shards) {
            shard.flush();
        }
    }

    @Override
    public void close() throws IOException {
        // Stop compactor
        running.set(false);
        compactorThread.interrupt();
        try {
            compactorThread.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        // Close all shard writers — this flushes remaining buffered events
        // and makes their final segment files available
        for (ShardWriter shard : shards) {
            try {
                shard.closeAndEnqueue();
            } catch (IOException e) {
                logger.error("Error closing shard {}: {}", shard.shardId, e.getMessage());
            }
        }

        // Final compaction of any remaining segments
        compact();

        logger.info("ShardedEventWriter closed. {} compacted files produced.", compactedCounter.get());
    }

    // --- Compactor ---

    private void runCompactor() {
        while (running.get()) {
            try {
                Thread.sleep(COMPACTOR_INTERVAL_MS);
                if (completedSegments.size() >= compactThreshold) {
                    compact();
                }
            } catch (InterruptedException e) {
                // Shutdown signal — exit loop
                break;
            } catch (IOException e) {
                logger.error("Compactor error: {}", e.getMessage());
            }
        }
    }

    private void compact() throws IOException {
        List<Path> toCompact = new ArrayList<>();
        Path segment;
        while ((segment = completedSegments.poll()) != null) {
            toCompact.add(segment);
        }

        if (toCompact.isEmpty()) {
            return;
        }

        int seq = compactedCounter.incrementAndGet();
        Path compactedPath = outputDir.resolve(
                String.format("compacted-%04d.jsonl", seq));

        // Concatenate all segment files into the compacted file
        try (var out = Files.newBufferedWriter(compactedPath,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            for (Path src : toCompact) {
                if (Files.exists(src)) {
                    for (String line : Files.readAllLines(src)) {
                        out.write(line);
                        out.newLine();
                    }
                    Files.delete(src);
                }
            }
        }

        logger.info("Compacted {} segments into {}", toCompact.size(), compactedPath.getFileName());
    }

    // --- Per-shard writer ---

    class ShardWriter implements EventWriter {

        private final int shardId;
        private int segmentSeq = 1;
        private int eventCount = 0;
        private Path currentSegmentPath;
        private JsonlEventWriter delegate;

        ShardWriter(int shardId) throws IOException {
            this.shardId = shardId;
            this.currentSegmentPath = segmentPath(segmentSeq);
            this.delegate = new JsonlEventWriter(currentSegmentPath);
        }

        @Override
        public void write(SecurityEvent event) throws IOException {
            delegate.write(event);
            if (++eventCount >= eventsPerSegment) {
                rotate();
            }
        }

        @Override
        public void flush() throws IOException {
            delegate.flush();
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }

        /**
         * Closes the current segment and enqueues it for compaction.
         * Called during ShardedEventWriter.close().
         */
        void closeAndEnqueue() throws IOException {
            delegate.flush();
            delegate.close();
            if (eventCount > 0) {
                completedSegments.add(currentSegmentPath);
            }
        }

        private void rotate() throws IOException {
            delegate.flush();
            delegate.close();
            completedSegments.add(currentSegmentPath);

            segmentSeq++;
            eventCount = 0;
            currentSegmentPath = segmentPath(segmentSeq);
            delegate = new JsonlEventWriter(currentSegmentPath);
        }

        private Path segmentPath(int seq) {
            return outputDir.resolve(
                    String.format("shard-%d-%04d.jsonl", shardId, seq));
        }
    }
}
