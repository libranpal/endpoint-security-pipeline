package com.pipeline.api;

import com.pipeline.api.services.EventQueryService;
import com.pipeline.api.facades.EventService;
import com.pipeline.model.SecurityEvent;
import com.pipeline.db.sqlite.SqliteEventRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class EventQueryServiceTest {

    private SqliteEventRepository repository;
    private EventQueryService service;

    @BeforeEach
    void setUp(@TempDir Path tempDir) throws Exception {
        repository = new SqliteEventRepository(tempDir.resolve("test.db").toString(), 100);
        repository.initSchema();

        EventService eventService = new EventService(repository);
        service = new EventQueryService(eventService);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (repository != null) repository.close();
    }

    // --- Validation tests ---

    @Test
    void getSummaryThrowsForNullEndpointId() {
        assertThrows(IllegalArgumentException.class, () -> service.getSummary(null));
    }

    @Test
    void getSummaryThrowsForBlankEndpointId() {
        assertThrows(IllegalArgumentException.class, () -> service.getSummary("  "));
    }

    // --- Data tests ---

    @Test
    void getSummaryReturnsEmptyForUnknownEndpoint() throws Exception {
        var result = service.getSummary("ep-nonexistent");
        assertTrue(result.isEmpty());
    }

    @Test
    void getSummaryReturnsTotalEventCount() throws Exception {
        insertEvents("ep-001", "process_start", "chrome.exe", 5);
        insertEvents("ep-001", "file_access", "notepad.exe", 3);
        insertEvents("ep-002", "network_connection", "firefox.exe", 10);

        var result = service.getSummary("ep-001");

        assertTrue(result.isPresent());
        assertEquals(8, result.get().totalEvents());
    }

    @Test
    void getSummaryReturnsMostFrequentProcess() throws Exception {
        insertEvents("ep-001", "process_start", "chrome.exe", 10);
        insertEvents("ep-001", "file_access", "notepad.exe", 3);
        insertEvents("ep-001", "network_connection", "powershell.exe", 7);

        var result = service.getSummary("ep-001");

        assertTrue(result.isPresent());
        assertEquals("chrome.exe", result.get().mostFrequentProcess());
    }

    @Test
    void getSummaryReturnsEventTypeBreakdownSortedByCountDesc() throws Exception {
        insertEvents("ep-001", "file_access", "chrome.exe", 15);
        insertEvents("ep-001", "process_start", "chrome.exe", 5);
        insertEvents("ep-001", "network_connection", "chrome.exe", 10);

        var result = service.getSummary("ep-001");

        assertTrue(result.isPresent());
        Map<String, Long> breakdown = result.get().eventTypeBreakdown();
        assertEquals(3, breakdown.size());

        // Verify order (LinkedHashMap preserves insertion order = sorted by count desc)
        var keys = breakdown.keySet().iterator();
        assertEquals("file_access", keys.next());
        assertEquals("network_connection", keys.next());
        assertEquals("process_start", keys.next());

        // Verify counts
        assertEquals(15L, breakdown.get("file_access"));
        assertEquals(10L, breakdown.get("network_connection"));
        assertEquals(5L, breakdown.get("process_start"));
    }

    @Test
    void getSummaryIncludesCorrectEndpointId() throws Exception {
        insertEvents("ep-abc", "process_start", "chrome.exe", 1);

        var result = service.getSummary("ep-abc");

        assertTrue(result.isPresent());
        assertEquals("ep-abc", result.get().endpointId());
    }

    @Test
    void getSummaryIsolatesDataBetweenEndpoints() throws Exception {
        insertEvents("ep-001", "process_start", "chrome.exe", 5);
        insertEvents("ep-002", "file_access", "notepad.exe", 3);

        var summary1 = service.getSummary("ep-001");
        var summary2 = service.getSummary("ep-002");

        assertTrue(summary1.isPresent());
        assertTrue(summary2.isPresent());
        assertEquals(5, summary1.get().totalEvents());
        assertEquals(3, summary2.get().totalEvents());
        assertEquals("chrome.exe", summary1.get().mostFrequentProcess());
        assertEquals("notepad.exe", summary2.get().mostFrequentProcess());
    }

    private void insertEvents(String endpointId, String eventType, String processName, int count)
            throws Exception {
        for (int i = 0; i < count; i++) {
            repository.save(new SecurityEvent(
                    "2026-01-30T12:00:" + String.format("%02d", i) + "Z",
                    endpointId, eventType, "user-001", processName, false, null, null));
        }
        repository.flush();
    }
}
