package com.pipeline.writer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.model.SecurityEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JsonlEventWriterTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void writesOneJsonObjectPerLine(@TempDir Path tempDir) throws IOException {
        Path file = tempDir.resolve("test.jsonl");

        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(normalEvent("chrome.exe"));
            writer.write(normalEvent("notepad.exe"));
            writer.flush();
        }

        List<String> lines = Files.readAllLines(file);
        assertEquals(2, lines.size());

        // Each line must be valid JSON
        for (String line : lines) {
            assertDoesNotThrow(() -> mapper.readTree(line));
        }
    }

    @Test
    void outputContainsExpectedJsonFields(@TempDir Path tempDir) throws IOException {
        Path file = tempDir.resolve("test.jsonl");
        String timestamp = Instant.now().toString();

        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(new SecurityEvent(
                    timestamp, "ep-abc", "file_access",
                    "user-42", "cmd.exe", false, null, null));
            writer.flush();
        }

        String line = Files.readAllLines(file).getFirst();
        JsonNode node = mapper.readTree(line);

        assertEquals(timestamp, node.get("timestamp").asText());
        assertEquals("ep-abc", node.get("endpoint_id").asText());
        assertEquals("file_access", node.get("event_type").asText());
        assertEquals("user-42", node.get("user_id").asText());
        assertEquals("cmd.exe", node.get("process_name").asText());
        assertFalse(node.get("is_alert").asBoolean());
    }

    @Test
    void alertFieldsIncludedWhenPresent(@TempDir Path tempDir) throws IOException {
        Path file = tempDir.resolve("test.jsonl");

        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(new SecurityEvent(
                    Instant.now().toString(), "ep-abc", "process_start",
                    "user-42", "powershell.exe", true, 95, "Suspicious activity"));
            writer.flush();
        }

        String line = Files.readAllLines(file).getFirst();
        JsonNode node = mapper.readTree(line);

        assertTrue(node.get("is_alert").asBoolean());
        assertEquals(95, node.get("alert_score").asInt());
        assertEquals("Suspicious activity", node.get("alert_reason").asText());
    }

    @Test
    void alertFieldsOmittedWhenNull(@TempDir Path tempDir) throws IOException {
        Path file = tempDir.resolve("test.jsonl");

        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(normalEvent("chrome.exe"));
            writer.flush();
        }

        String line = Files.readAllLines(file).getFirst();
        JsonNode node = mapper.readTree(line);

        assertFalse(node.has("alert_score"));
        assertFalse(node.has("alert_reason"));
    }

    @Test
    void appendsToExistingFile(@TempDir Path tempDir) throws IOException {
        Path file = tempDir.resolve("test.jsonl");

        // First write
        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(normalEvent("chrome.exe"));
            writer.flush();
        }

        // Second write — should append, not overwrite
        try (JsonlEventWriter writer = new JsonlEventWriter(file)) {
            writer.write(normalEvent("notepad.exe"));
            writer.flush();
        }

        List<String> lines = Files.readAllLines(file);
        assertEquals(2, lines.size());
    }

    private SecurityEvent normalEvent(String processName) {
        return new SecurityEvent(
                Instant.now().toString(), "ep-001", "process_start",
                "user-001", processName, false, null, null);
    }
}
