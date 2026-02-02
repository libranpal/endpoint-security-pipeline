package com.pipeline.model.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * API response item for GET /api/v1/alerts.
 */
public record AlertResponse(
        String timestamp,
        @JsonProperty("endpoint_id") String endpointId,
        @JsonProperty("event_type") String eventType,
        @JsonProperty("user_id") String userId,
        @JsonProperty("process_name") String processName,
        @JsonProperty("alert_score") int alertScore,
        @JsonProperty("alert_reason") String alertReason
) {}
