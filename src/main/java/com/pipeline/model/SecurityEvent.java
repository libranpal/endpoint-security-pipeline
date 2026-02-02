package com.pipeline.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Represents an event for any kind.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SecurityEvent(
        String timestamp,
        @JsonProperty("endpoint_id") String endpointId,
        @JsonProperty("event_type") String eventType,
        @JsonProperty("user_id") String userId,
        @JsonProperty("process_name") String processName,
        @JsonProperty("is_alert") boolean isAlert,
        @JsonProperty("alert_score") Integer alertScore,
        @JsonProperty("alert_reason") String alertReason
) {}
