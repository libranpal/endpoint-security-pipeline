package com.pipeline.generator;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.processor.EventProcessor;
import com.pipeline.writer.JsonlEventWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class EventGeneratorTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void generatesEventsWithAllRequiredFields(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 0.0);

        runGeneratorBriefly(generator);
        writer.close();

        List<String> lines = Files.readAllLines(file);
        assertFalse(lines.isEmpty());

        for (String line : lines) {
            JsonNode node = mapper.readTree(line);
            assertTrue(node.has("timestamp"), "Missing timestamp");
            assertTrue(node.has("endpoint_id"), "Missing endpoint_id");
            assertTrue(node.has("event_type"), "Missing event_type");
            assertTrue(node.has("user_id"), "Missing user_id");
            assertTrue(node.has("process_name"), "Missing process_name");
            assertTrue(node.has("is_alert"), "Missing is_alert");

            // Validate timestamp is ISO 8601
            assertDoesNotThrow(() -> Instant.parse(node.get("timestamp").asText()));

            // Validate endpoint_id has expected prefix
            assertTrue(node.get("endpoint_id").asText().startsWith("ep-"));

            // Validate event_type is one of the expected values
            String eventType = node.get("event_type").asText();
            assertTrue(List.of("process_start", "file_access", "network_connection").contains(eventType),
                    "Unexpected event_type: " + eventType);
        }
    }

    @Test
    void noDenylistProcessesInOutput(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 0.0);

        runGeneratorBriefly(generator);
        writer.close();

        List<String> lines = Files.readAllLines(file);
        for (String line : lines) {
            JsonNode node = mapper.readTree(line);
            String processName = node.get("process_name").asText();
            assertNotEquals("system_idle_process", processName);
            assertNotEquals("svchost.exe", processName);
        }
    }

    @Test
    void zeroAlertPercentageProducesNoAlerts(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 0.0);

        runGeneratorBriefly(generator);
        writer.close();

        List<String> lines = Files.readAllLines(file);
        assertFalse(lines.isEmpty());

        for (String line : lines) {
            JsonNode node = mapper.readTree(line);
            assertFalse(node.get("is_alert").asBoolean());
            assertFalse(node.has("alert_score"));
            assertFalse(node.has("alert_reason"));
        }
    }

    @Test
    void fullAlertPercentageProducesAllAlerts(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 1.0);

        runGeneratorBriefly(generator);
        writer.close();

        List<String> lines = Files.readAllLines(file);
        assertFalse(lines.isEmpty());

        for (String line : lines) {
            JsonNode node = mapper.readTree(line);
            assertTrue(node.get("is_alert").asBoolean());
            assertTrue(node.has("alert_score"));
            assertTrue(node.has("alert_reason"));

            int score = node.get("alert_score").asInt();
            assertTrue(score >= 1 && score <= 100, "alert_score out of range: " + score);
        }
    }

    @Test
    void alertEventsContainScoreAndReason(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        // 100% alerts to guarantee we get some
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 1.0);

        runGeneratorBriefly(generator);
        writer.close();

        List<String> lines = Files.readAllLines(file);
        JsonNode node = mapper.readTree(lines.getFirst());

        assertTrue(node.get("is_alert").asBoolean());
        assertTrue(node.get("alert_score").isInt());
        assertTrue(node.get("alert_reason").isTextual());
        assertFalse(node.get("alert_reason").asText().isEmpty());
    }

    @Test
    void stopGracefullyTerminatesGenerator(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("test.jsonl");
        EventProcessor processor = new EventProcessor();
        JsonlEventWriter writer = new JsonlEventWriter(file);
        EventGenerator generator = new EventGenerator(processor, new DefaultGenerationMode(writer), 0.03);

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
        generatorThread.join(1000);

        assertFalse(generatorThread.isAlive(), "Generator thread should have stopped");
        writer.close();

        List<String> lines = Files.readAllLines(file);
        assertFalse(lines.isEmpty(), "Should have generated events before stopping");
    }

    /**
     * Runs the generator briefly in a separate thread, then stops it.
     */
    private void runGeneratorBriefly(EventGenerator generator) throws Exception {
        Thread thread = new Thread(() -> {
            try {
                generator.run();
            } catch (IOException e) {
                fail("Generator threw IOException: " + e.getMessage());
            }
        });
        thread.start();
        Thread.sleep(200);
        generator.stop();
        thread.join(1000);
    }
}
