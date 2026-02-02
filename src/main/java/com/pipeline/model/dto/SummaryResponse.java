package com.pipeline.model.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * API response for GET /api/v1/summary/{endpoint_id}.
 */
public record SummaryResponse(
        @JsonProperty("endpoint_id") String endpointId,
        @JsonProperty("total_events") long totalEvents,
        @JsonProperty("most_frequent_process") String mostFrequentProcess,
        @JsonProperty("event_type_breakdown") Map<String, Long> eventTypeBreakdown
) {}
