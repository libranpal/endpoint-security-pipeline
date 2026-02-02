package com.pipeline.generator;

import com.pipeline.model.SecurityEvent;
import com.pipeline.processor.EventProcessor;
import com.pipeline.writer.JsonlEventWriter;
import com.pipeline.writer.ShardedEventWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Benchmark comparing default (single-threaded) vs advanced (parallel sharded) generation modes.
 * Generates 50,000 events in each mode and reports wall-clock time and throughput.
 */
class GeneratorBenchmarkTest {

    private static final Logger logger = LoggerFactory.getLogger(GeneratorBenchmarkTest.class);
    private static final int EVENT_COUNT = 50_000;
    private static final double ALERT_PCT = 0.03;

    private static final List<String> PROCESS_NAMES = List.of(
            "cmd.exe", "powershell.exe", "chrome.exe", "firefox.exe",
            "explorer.exe", "notepad.exe", "python.exe", "java.exe",
            "system_idle_process", "svchost.exe"
    );
    private static final List<String> EVENT_TYPES = List.of(
            "process_start", "file_access", "network_connection"
    );
    private static final List<String> ALERT_REASONS = List.of(
            "Suspicious PowerShell execution with encoded command",
            "Unauthorized file access in system directory",
            "Outbound connection to known malicious IP"
    );

    private final EventProcessor processor = new EventProcessor();

    @Test
    void benchmarkDefaultVsAdvanced(@TempDir Path tempDir) throws Exception {
        int cores = Runtime.getRuntime().availableProcessors();

        // --- Default mode (single-threaded, single file) ---
        Path defaultFile = tempDir.resolve("default-events.jsonl");
        long defaultElapsed;
        long defaultLines;

        try (var writer = new JsonlEventWriter(defaultFile)) {
            var mode = new DefaultGenerationMode(writer);
            AtomicLong count = new AtomicLong();

            Supplier<Optional<SecurityEvent>> supplier = () -> {
                if (count.incrementAndGet() > EVENT_COUNT) {
                    mode.stop();
                    return Optional.empty();
                }
                return processor.normalize(randomEvent());
            };

            long start = System.nanoTime();
            mode.execute(supplier);
            defaultElapsed = System.nanoTime() - start;
        }

        try (Stream<String> lines = Files.lines(defaultFile)) {
            defaultLines = lines.count();
        }

        // --- Advanced mode (parallel, sharded) ---
        Path advancedDir = tempDir.resolve("advanced");
        long advancedElapsed;
        long advancedLines;

        try (var shardedWriter = new ShardedEventWriter(advancedDir, cores, 1000, 10)) {
            var mode = new ParallelGenerationMode(shardedWriter, cores);
            AtomicLong count = new AtomicLong();

            Supplier<Optional<SecurityEvent>> supplier = () -> {
                if (count.incrementAndGet() > EVENT_COUNT) {
                    mode.stop();
                    return Optional.empty();
                }
                return processor.normalize(randomEvent());
            };

            long start = System.nanoTime();
            mode.execute(supplier);
            advancedElapsed = System.nanoTime() - start;
        }

        // Count all lines across shard and compacted files
        advancedLines = 0;
        try (Stream<Path> files = Files.walk(advancedDir)) {
            List<Path> jsonlFiles = files
                    .filter(p -> p.toString().endsWith(".jsonl"))
                    .toList();
            for (Path f : jsonlFiles) {
                try (Stream<String> lines = Files.lines(f)) {
                    advancedLines += lines.count();
                }
            }
        }

        // --- Results ---
        double defaultMs = defaultElapsed / 1_000_000.0;
        double advancedMs = advancedElapsed / 1_000_000.0;
        double speedup = defaultMs / advancedMs;

        logger.info("=== Generation Benchmark ({} events) ===", EVENT_COUNT);
        logger.info("");
        logger.info("  Default mode (single-threaded):");
        logger.info("    Time:       {}", formatDuration(defaultMs));
        logger.info("    Events:     {}", defaultLines);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", defaultLines / (defaultMs / 1000)));
        logger.info("");
        logger.info("  Advanced mode ({} threads/shards):", cores);
        logger.info("    Time:       {}", formatDuration(advancedMs));
        logger.info("    Events:     {}", advancedLines);
        logger.info("    Throughput: {} events/sec", String.format("%,.0f", advancedLines / (advancedMs / 1000)));
        logger.info("");
        logger.info("  Speedup:      {}x", String.format("%.1f", speedup));
        logger.info("  Cores:        {}", cores);

        // Sanity checks
        assertTrue(defaultLines > 0, "Default mode should produce events");
        assertTrue(advancedLines > 0, "Advanced mode should produce events");
    }

    private SecurityEvent randomEvent() {
        var rng = ThreadLocalRandom.current();
        Integer alertScore = null;
        String alertReason = null;
        if (rng.nextDouble() < ALERT_PCT) {
            alertScore = rng.nextInt(1, 101);
            alertReason = ALERT_REASONS.get(rng.nextInt(ALERT_REASONS.size()));
        }
        return new SecurityEvent(
                Instant.now().toString(),
                "ep-" + String.format("%03d", rng.nextInt(20)),
                EVENT_TYPES.get(rng.nextInt(EVENT_TYPES.size())),
                "user-" + String.format("%03d", rng.nextInt(50)),
                PROCESS_NAMES.get(rng.nextInt(PROCESS_NAMES.size())),
                false, alertScore, alertReason
        );
    }

    private static String formatDuration(double ms) {
        if (ms < 1000) return String.format("%.0f ms", ms);
        return String.format("%.2f s", ms / 1000);
    }
}
