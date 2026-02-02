package com.pipeline.api.services;

import com.pipeline.api.facades.EventService;
import com.pipeline.model.dto.SummaryResponse;

import java.util.Optional;

/**
 * Validates incoming event query parameters and delegates to {@link EventService}
 * for business logic. Knows nothing about HTTP or database specifics.
 */
public class EventQueryService {

    private final EventService eventService;

    public EventQueryService(EventService eventService) {
        this.eventService = eventService;
    }

    /**
     * Validates the endpoint ID, then returns a summary for the given endpoint,
     * or empty if the endpoint has no events.
     */
    public Optional<SummaryResponse> getSummary(String endpointId) throws Exception {
        if (endpointId == null || endpointId.isBlank()) {
            throw new IllegalArgumentException("endpoint_id is required");
        }
        return eventService.getSummary(endpointId);
    }
}
