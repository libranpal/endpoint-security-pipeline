package com.pipeline.processor;

import com.pipeline.model.SecurityEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class EventProcessorTest {

    private EventProcessor processor;

    @BeforeEach
    void setUp() {
        processor = new EventProcessor();
    }

    // --- Timestamp validation ---

    @Test
    void normalizeAcceptsValidIso8601Timestamp() {
        SecurityEvent event = normalEvent(Instant.now().toString(), "chrome.exe");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isPresent());
    }

    @Test
    void normalizeRejectsInvalidTimestamp() {
        SecurityEvent event = normalEvent("not-a-timestamp", "chrome.exe");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isEmpty());
    }

    @Test
    void normalizeRejectsNullTimestamp() {
        SecurityEvent event = normalEvent(null, "chrome.exe");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isEmpty());
    }

    // --- Denylist filtering ---

    @Test
    void normalizeFiltersDenylistProcess_systemIdleProcess() {
        SecurityEvent event = normalEvent(Instant.now().toString(), "system_idle_process");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isEmpty());
    }

    @Test
    void normalizeFiltersDenylistProcess_svchost() {
        SecurityEvent event = normalEvent(Instant.now().toString(), "svchost.exe");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isEmpty());
    }

    @Test
    void normalizeAllowsNonDenylistProcess() {
        SecurityEvent event = normalEvent(Instant.now().toString(), "chrome.exe");
        Optional<SecurityEvent> result = processor.normalize(event);
        assertTrue(result.isPresent());
        assertEquals("chrome.exe", result.get().processName());
    }

    // --- isAlert derivation ---

    @Test
    void normalizeSetsIsAlertTrueWhenAlertScorePresent() {
        SecurityEvent event = alertEvent(Instant.now().toString(), "chrome.exe", 85, "test reason");
        Optional<SecurityEvent> result = processor.normalize(event);

        assertTrue(result.isPresent());
        assertTrue(result.get().isAlert());
        assertEquals(85, result.get().alertScore());
        assertEquals("test reason", result.get().alertReason());
    }

    @Test
    void normalizeSetsIsAlertFalseWhenAlertScoreAbsent() {
        SecurityEvent event = normalEvent(Instant.now().toString(), "chrome.exe");
        Optional<SecurityEvent> result = processor.normalize(event);

        assertTrue(result.isPresent());
        assertFalse(result.get().isAlert());
        assertNull(result.get().alertScore());
        assertNull(result.get().alertReason());
    }

    // --- Field passthrough ---

    @Test
    void normalizePreservesAllFields() {
        String timestamp = Instant.now().toString();
        SecurityEvent event = new SecurityEvent(
                timestamp, "ep-abc123", "process_start",
                "user-42", "notepad.exe", false, null, null);

        Optional<SecurityEvent> result = processor.normalize(event);

        assertTrue(result.isPresent());
        SecurityEvent normalized = result.get();
        assertEquals(timestamp, normalized.timestamp());
        assertEquals("ep-abc123", normalized.endpointId());
        assertEquals("process_start", normalized.eventType());
        assertEquals("user-42", normalized.userId());
        assertEquals("notepad.exe", normalized.processName());
    }

    // --- Helpers ---

    private SecurityEvent normalEvent(String timestamp, String processName) {
        return new SecurityEvent(timestamp, "ep-001", "process_start",
                "user-001", processName, false, null, null);
    }

    private SecurityEvent alertEvent(String timestamp, String processName,
                                     int score, String reason) {
        return new SecurityEvent(timestamp, "ep-001", "process_start",
                "user-001", processName, false, score, reason);
    }
}
