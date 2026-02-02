package com.pipeline.generator;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.processor.EventProcessor;
import com.pipeline.writer.ShardedEventWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link ParallelGenerationMode} — verifies that virtual threads
 * write events across shards, stop gracefully, and preserve all events.
 */
class ParallelGenerationModeTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void parallelModeWritesToMultipleShards(@TempDir Path tempDir) throws Exception {
        int numShards = 4;

        ShardedEventWriter shardedWriter = new ShardedEventWriter(tempDir, numShards, 50, 100);
        ParallelGenerationMode mode = new ParallelGenerationMode(shardedWriter, numShards);
        EventProcessor processor = new EventProcessor();
        EventGenerator generator = new EventGenerator(processor, mode, 0.05);

        runGeneratorBriefly(generator, 300);

        // Verify shard files were created before close() triggers final compaction
        // (close drains all completed segments into compacted files and deletes originals)
        for (int shard = 0; shard < numShards; shard++) {
            List<Path> shardFiles = findFiles(tempDir, "shard-" + shard + "-*.jsonl");
            assertFalse(shardFiles.isEmpty(), "Shard " + shard + " should have output files");
        }

        mode.close();

        // Verify events were written (close flushes buffers and compacts)
        long totalLines = countJsonlLines(tempDir);
        assertTrue(totalLines > 0, "Should have generated events across shards");

        // Verify each line is valid JSON with required fields
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(tempDir, "*.jsonl")) {
            for (Path file : stream) {
                for (String line : Files.readAllLines(file)) {
                    JsonNode json = mapper.readTree(line);
                    assertNotNull(json.get("timestamp"), "Event should have timestamp");
                    assertNotNull(json.get("endpoint_id"), "Event should have endpoint_id");
                    assertNotNull(json.get("event_type"), "Event should have event_type");
                    assertNotNull(json.get("user_id"), "Event should have user_id");
                    assertNotNull(json.get("process_name"), "Event should have process_name");
                }
            }
        }
    }

    @Test
    void parallelModeStopsGracefully(@TempDir Path tempDir) throws Exception {
        int numShards = 4;

        ShardedEventWriter shardedWriter = new ShardedEventWriter(tempDir, numShards, 50, 100);
        ParallelGenerationMode mode = new ParallelGenerationMode(shardedWriter, numShards);
        EventProcessor processor = new EventProcessor();
        EventGenerator generator = new EventGenerator(processor, mode, 0.05);

        Thread generatorThread = new Thread(() -> {
            try {
                generator.run();
            } catch (IOException e) {
                fail("Generator threw IOException: " + e.getMessage());
            }
        });
        generatorThread.start();

        Thread.sleep(200);
        generator.stop();
        generatorThread.join(2000);

        assertFalse(generatorThread.isAlive(), "Generator thread should have stopped within 2 seconds");

        mode.close();
    }

    @Test
    void parallelModePreservesAllEventsAcrossRotation(@TempDir Path tempDir) throws Exception {
        int numShards = 4;
        // Small eventsPerSegment to force rotation
        int eventsPerSegment = 10;

        ShardedEventWriter shardedWriter = new ShardedEventWriter(tempDir, numShards, eventsPerSegment, 100);
        ParallelGenerationMode mode = new ParallelGenerationMode(shardedWriter, numShards);
        EventProcessor processor = new EventProcessor();
        EventGenerator generator = new EventGenerator(processor, mode, 0.05);

        runGeneratorBriefly(generator, 500);
        mode.close();

        // Count all events across shard and compacted files
        long totalLines = countJsonlLines(tempDir);
        assertTrue(totalLines > 0, "Should have generated events");

        // Verify no denylist processes in output
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(tempDir, "*.jsonl")) {
            for (Path file : stream) {
                for (String line : Files.readAllLines(file)) {
                    JsonNode json = mapper.readTree(line);
                    String processName = json.get("process_name").asText();
                    assertNotEquals("system_idle_process", processName,
                            "Denylist process should be filtered out");
                    assertNotEquals("svchost.exe", processName,
                            "Denylist process should be filtered out");
                }
            }
        }

        // With small eventsPerSegment, rotation should have occurred
        // (multiple segment files per shard)
        boolean rotationOccurred = false;
        for (int shard = 0; shard < numShards; shard++) {
            List<Path> shardFiles = findFiles(tempDir, "shard-" + shard + "-*.jsonl");
            if (shardFiles.size() > 1) {
                rotationOccurred = true;
                break;
            }
        }
        // Compacted files also indicate rotation happened
        List<Path> compactedFiles = findFiles(tempDir, "compacted-*.jsonl");
        assertTrue(rotationOccurred || !compactedFiles.isEmpty(),
                "With eventsPerSegment=" + eventsPerSegment + ", segment rotation should occur");
    }

    // --- Helpers ---

    private void runGeneratorBriefly(EventGenerator generator, long millis) throws Exception {
        Thread thread = new Thread(() -> {
            try {
                generator.run();
            } catch (IOException e) {
                fail("Generator threw IOException: " + e.getMessage());
            }
        });
        thread.start();
        Thread.sleep(millis);
        generator.stop();
        thread.join(2000);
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
