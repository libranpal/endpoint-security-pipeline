package com.pipeline.generator;

import com.pipeline.model.SecurityEvent;
import com.pipeline.processor.EventProcessor;
import com.pipeline.writer.JsonlEventWriter;
import com.pipeline.writer.ShardedEventWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;

public final class EventGenerator {

    private static final Logger logger = LoggerFactory.getLogger(EventGenerator.class);

    // All constants below should come from outside or a part of some configuration in the real world.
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
            "Outbound connection to known malicious IP",
            "Privilege escalation attempt detected",
            "Anomalous process spawning pattern"
    );

    private static final double DEFAULT_ALERT_PERCENTAGE = 0.03;
    private static final String DEFAULT_OUTPUT_PATH = "events.jsonl";
    private static final int NUM_ENDPOINTS = 20;
    private static final int NUM_USERS = 50;
    private static final int DEFAULT_COMPACT_THRESHOLD = 5;
    private static final int DEFAULT_EVENTS_PER_SEGMENT = 1000;

    private final EventProcessor processor;
    private final GenerationMode mode;
    private final double alertPercentage;
    private final CountDownLatch stopped = new CountDownLatch(1);
    private final List<String> endpointIds;
    private final List<String> userIds;

    public EventGenerator(EventProcessor processor, GenerationMode mode, double alertPercentage) {
        this.processor = processor;
        this.mode = mode;
        this.alertPercentage = alertPercentage;
        this.endpointIds = generateIds("ep-", NUM_ENDPOINTS);
        this.userIds = generateIds("user-", NUM_USERS);
    }

    public static void main(String[] args) throws IOException {
        String outputFile = DEFAULT_OUTPUT_PATH;
        double alertPct = DEFAULT_ALERT_PERCENTAGE;
        boolean advanced = false;
        int compactThreshold = DEFAULT_COMPACT_THRESHOLD;

        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--output", "-o" -> outputFile = args[++i];
                    case "--alert-pct", "-a" -> {
                        alertPct = Double.parseDouble(args[++i]) / 100.0;
                        if (alertPct < 0 || alertPct > 1) {
                            logger.error("--alert-pct must be between 0 and 100");
                            return;
                        }
                    }
                    case "--advanced" -> advanced = true;
                    case "--compact-threshold" -> compactThreshold = Integer.parseInt(args[++i]);
                    case "--help", "-h" -> {
                        printUsage();
                        return;
                    }
                    default -> {
                        logger.error("Unknown option: {}", args[i]);
                        printUsage();
                        return;
                    }
                }
            }
        } catch (ArrayIndexOutOfBoundsException e) {
            logger.error("Missing value for argument");
            printUsage();
            return;
        } catch (NumberFormatException e) {
            logger.error("--alert-pct must be a number");
            printUsage();
            return;
        }

        // Create mode — the only branching point. Everything below is unified.
        GenerationMode mode;
        int numThreads = 0;

        Path outputDir = Path.of(outputFile);
        if (advanced) {
            numThreads = Runtime.getRuntime().availableProcessors();
            ShardedEventWriter shardedWriter = new ShardedEventWriter(
                    outputDir, numThreads, DEFAULT_EVENTS_PER_SEGMENT, compactThreshold);
            mode = new ParallelGenerationMode(shardedWriter, numThreads);
        } else {
            Path outputPath = outputDir;
            Path parentDir = outputPath.toAbsolutePath().getParent();
            if (parentDir != null && !Files.isDirectory(parentDir)) {
                logger.error("Output directory does not exist: {}", parentDir);
                return;
            }
            mode = new DefaultGenerationMode(new JsonlEventWriter(outputPath));
        }

        EventProcessor processor = new EventProcessor();
        EventGenerator generator = new EventGenerator(processor, mode, alertPct);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                generator.stop();
            } catch (Exception e) {
                logger.error("Error stopping generator: {}", e.getMessage());
            } finally {
                try {
                    mode.close();
                    logger.info("Shutting down. Writer closed.");
                } catch (Exception e) {
                    logger.error("Error closing writer: {}", e.getMessage());
                }
            }
        }));

        if (advanced) {
            logger.info("=== Endpoint Event Generator (Advanced Mode) ===");
            logger.info("  Output dir:        {}", outputDir.toAbsolutePath());
            logger.info("  Threads/Shards:    {}", numThreads);
            logger.info("  Events/Segment:    {}", DEFAULT_EVENTS_PER_SEGMENT);
            logger.info("  Compact threshold: {}", compactThreshold);
            logger.info("  Alert rate:        {}%", String.format("%.0f", alertPct * 100));
            logger.info("  NOTE: Timestamps are NOT globally ordered across shards.");
        } else {
            logger.info("=== Endpoint Event Generator ===");
            logger.info("  Output:     {}", outputDir.toAbsolutePath());
            logger.info("  Alert rate: {}%", String.format("%.0f", alertPct * 100));
        }
        logger.info("  Press Ctrl+C to stop.");

        generator.run();
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -jar pipeline.jar [options]

                Options:
                  -o, --output          Output file path or directory (default: {})
                  -a, --alert-pct       Alert percentage 1-100 (default: {})
                  --advanced            High-throughput mode: platform threads write to sharded files
                  --compact-threshold N Segments before compaction (default: {}, advanced mode only)
                  -h, --help            Show this help message""",
                DEFAULT_OUTPUT_PATH, String.format("%.0f", DEFAULT_ALERT_PERCENTAGE * 100),
                DEFAULT_COMPACT_THRESHOLD);
    }

    /**
     * Signals the generation mode to stop and waits for it to finish.
     */
    public void stop() throws InterruptedException {
        mode.stop();
        stopped.await();
    }

    /**
     * Delegates to the injected {@link GenerationMode} strategy.
     * The mode controls threading, flush, and pacing.
     */
    public void run() throws IOException {
        try {
            mode.execute(this::generateAndNormalize);
        } finally {
            stopped.countDown();
        }
    }

    private Optional<SecurityEvent> generateAndNormalize() {
        return processor.normalize(generateRawEvent());
    }

    private SecurityEvent generateRawEvent() {
        String timestamp = Instant.now().toString();
        String endpointId = pick(endpointIds);
        String eventType = pick(EVENT_TYPES);
        String userId = pick(userIds);
        String processName = pick(PROCESS_NAMES);

        Integer alertScore = null;
        String alertReason = null;

        if (ThreadLocalRandom.current().nextDouble() < alertPercentage) {
            alertScore = ThreadLocalRandom.current().nextInt(1, 101);
            alertReason = pick(ALERT_REASONS);
        }

        // Keeping a simple ctor. Could be a factory method to create different versions but
        // looks unnecessary complex IMHO.
        return new SecurityEvent(
                timestamp, endpointId, eventType,
                userId, processName, false,
                alertScore, alertReason);
    }

    private <T> T pick(List<T> items) {
        return items.get(ThreadLocalRandom.current().nextInt(items.size()));
    }

    private static List<String> generateIds(String prefix, int count) {
        return java.util.stream.IntStream.range(0, count)
                .mapToObj(i -> prefix + String.format("%08x", ThreadLocalRandom.current().nextInt()))
                .toList();
    }
}
