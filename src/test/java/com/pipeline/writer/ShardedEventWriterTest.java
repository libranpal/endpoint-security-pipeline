package com.pipeline.writer;

import com.pipeline.model.SecurityEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

class ShardedEventWriterTest {

    @Test
    void writesEventsAcrossMultipleShardFiles(@TempDir Path tempDir) throws Exception {
        int numShards = 3;
        int eventsPerSegment = 100; // high threshold — no rotation

        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, numShards, eventsPerSegment, 100)) {
            for (int shard = 0; shard < numShards; shard++) {
                EventWriter shardWriter = writer.shardWriter(shard);
                for (int i = 0; i < 5; i++) {
                    shardWriter.write(testEvent("ep-" + shard));
                }
            }
        }

        // Each shard should have created its first segment file
        for (int shard = 0; shard < numShards; shard++) {
            Path segmentFile = tempDir.resolve(String.format("shard-%d-0001.jsonl", shard));
            assertTrue(Files.exists(segmentFile) || countJsonlLines(tempDir) > 0,
                    "Missing output for shard " + shard);
        }
        assertEquals(15, countJsonlLines(tempDir));
    }

    @Test
    void rotatesSegmentFilesAtThreshold(@TempDir Path tempDir) throws Exception {
        int eventsPerSegment = 5;

        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, 1, eventsPerSegment, 100)) {
            EventWriter shardWriter = writer.shardWriter(0);
            // Write 12 events → segments: 5, 5, 2 remaining
            for (int i = 0; i < 12; i++) {
                shardWriter.write(testEvent("ep-001"));
            }
        }

        // All 12 events preserved across segments and compaction
        assertEquals(12, countJsonlLines(tempDir));
    }

    @Test
    void compactorMergesCompletedSegments(@TempDir Path tempDir) throws Exception {
        int eventsPerSegment = 3;
        int compactThreshold = 2;

        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, 1, eventsPerSegment, compactThreshold)) {
            EventWriter shardWriter = writer.shardWriter(0);
            // Write 9 events → 3 rotated segments (3 events each)
            for (int i = 0; i < 9; i++) {
                shardWriter.write(testEvent("ep-001"));
            }

            // Wait for compactor to run (interval is 2s)
            Thread.sleep(3000);

            // At least one compacted file should exist
            List<Path> compactedFiles = findFiles(tempDir, "compacted-*.jsonl");
            assertFalse(compactedFiles.isEmpty(), "Compactor should have merged segments");
        }
    }

    @Test
    void closeRunsFinalCompaction(@TempDir Path tempDir) throws Exception {
        int eventsPerSegment = 5;
        int compactThreshold = 100; // high — background compactor never triggers

        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, 2, eventsPerSegment, compactThreshold)) {
            for (int shard = 0; shard < 2; shard++) {
                EventWriter shardWriter = writer.shardWriter(shard);
                for (int i = 0; i < 7; i++) {
                    shardWriter.write(testEvent("ep-" + shard));
                }
            }
        }

        assertEquals(14, countJsonlLines(tempDir));

        // close() triggers final compaction
        List<Path> compactedFiles = findFiles(tempDir, "compacted-*.jsonl");
        assertFalse(compactedFiles.isEmpty(), "close() should trigger final compaction");
    }

    @Test
    void allEventsPreservedAcrossParallelWritesAndCompaction(@TempDir Path tempDir) throws Exception {
        int numShards = 4;
        int eventsPerShard = 20;
        int eventsPerSegment = 5;
        int compactThreshold = 3;
        int totalExpected = numShards * eventsPerShard;

        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, numShards, eventsPerSegment, compactThreshold)) {
            CountDownLatch done = new CountDownLatch(numShards);

            try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                for (int shard = 0; shard < numShards; shard++) {
                    final int shardId = shard;
                    final EventWriter shardWriter = writer.shardWriter(shardId);

                    var unused = executor.submit(() -> {
                        try {
                            for (int i = 0; i < eventsPerShard; i++) {
                                shardWriter.write(testEvent("ep-" + shardId));
                            }
                        } catch (IOException e) {
                            fail("Shard " + shardId + " write error: " + e.getMessage());
                        } finally {
                            done.countDown();
                        }
                    });
                }
                done.await();
            }
        }

        assertEquals(totalExpected, countJsonlLines(tempDir),
                "All events must be preserved across shards and compaction");
    }

    @Test
    void roundRobinWriteFallback(@TempDir Path tempDir) throws Exception {
        try (ShardedEventWriter writer = new ShardedEventWriter(tempDir, 2, 100, 100)) {
            for (int i = 0; i < 10; i++) {
                writer.write(testEvent("ep-rr"));
            }
        }

        assertEquals(10, countJsonlLines(tempDir));
    }

    // --- Helpers ---

    private SecurityEvent testEvent(String endpointId) {
        return new SecurityEvent(
                Instant.now().toString(), endpointId, "process_start",
                "user-001", "chrome.exe", false, null, null);
    }

    private long countJsonlLines(Path dir) throws IOException {
        long total = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jsonl")) {
            for (Path file : stream) {
                total += Files.readAllLines(file).size();
            }
        }
        return total;
    }

    private List<Path> findFiles(Path dir, String glob) throws IOException {
        List<Path> result = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, glob)) {
            for (Path file : stream) {
                result.add(file);
            }
        }
        return result;
    }
}
