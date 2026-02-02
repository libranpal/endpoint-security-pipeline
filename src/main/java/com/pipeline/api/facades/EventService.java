package com.pipeline.api.facades;

import com.pipeline.model.dto.SummaryResponse;
import com.pipeline.db.EventRepository;
import com.pipeline.db.EventRepository.EventGroup;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Business logic facade for event operations. Orchestrates repository calls
 * and builds domain responses. Knows nothing about HTTP or input validation.
 */
public class EventService {

    private final EventRepository eventRepository;

    public EventService(EventRepository eventRepository) {
        this.eventRepository = eventRepository;
    }

    /**
     * Returns a summary for the given endpoint, or empty if the endpoint has no events.
     * Uses a single DB query grouped by (event_type, process_name) and derives all
     * summary fields in Java.
     */
    public Optional<SummaryResponse> getSummary(String endpointId) throws Exception {
        List<EventGroup> groups = eventRepository.getEventGroups(endpointId);
        if (groups.isEmpty()) {
            return Optional.empty();
        }


        long totalEvents = 0;
        Map<String, Long> processCounts = new HashMap<>();
        Map<String, Long> eventTypeCounts = new HashMap<>();
        String mostFrequentProcess = null;
        long maxProcessCount = 0;

        for (EventGroup g : groups) {
            totalEvents += g.count();
            long processTotal = processCounts.merge(g.processName(), g.count(), Long::sum);
            if (processTotal > maxProcessCount) {
                maxProcessCount = processTotal;
                mostFrequentProcess = g.processName();
            }
            eventTypeCounts.merge(g.eventType(), g.count(), Long::sum);
        }

        // O(t log t) sort over distinct event types — unavoidable for value-ordered output.
        // t is small (bounded by event type cardinality, typically <10), so a heap or
        // inline sorted insertion would add complexity for no measurable gain.
        Map<String, Long> eventTypeBreakdown = eventTypeCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .collect(LinkedHashMap::new, (m, e) -> m.put(e.getKey(), e.getValue()), Map::putAll);

        return Optional.of(new SummaryResponse(
                endpointId, totalEvents, mostFrequentProcess, eventTypeBreakdown));
    }
}
