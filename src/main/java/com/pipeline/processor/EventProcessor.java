package com.pipeline.processor;

import com.pipeline.model.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Optional;
import java.util.Set;

/**
 * Normalizes and filters raw security events.
 * - Validates timestamp is ISO 8601
 * - Filters out denylist processes
 * - Derives is_alert from alert_score presence
 */
public final class EventProcessor {

    private static final Logger logger = LoggerFactory.getLogger(EventProcessor.class);

    // TODO:  In a real world application, this comes from outside, may be a policy or DB.
    private static final Set<String> DENY_LIST = Set.of(
            "system_idle_process", "svchost.exe"
    );

    /**
     * Normalizes a raw event. Returns empty if the event should be filtered out.
     */
    public Optional<SecurityEvent> normalize(SecurityEvent raw) {
        if (!isValidTimestamp(raw.timestamp())) {
            logger.warn("Dropping event with invalid timestamp: {}", raw.timestamp());
            return Optional.empty();
        }

        if (DENY_LIST.contains(raw.processName())) {
            logger.debug("Filtering denylist process: {}", raw.processName());
            return Optional.empty();
        }

        boolean isAlert = raw.alertScore() != null;

        SecurityEvent normalized = new SecurityEvent(
                raw.timestamp(),
                raw.endpointId(),
                raw.eventType(),
                raw.userId(),
                raw.processName(),
                isAlert,
                raw.alertScore(),
                raw.alertReason()
        );

        return Optional.of(normalized);
    }

    // Sanity check — we generate valid timestamps ourselves,
    // but validate in case the data source changes.
    private boolean isValidTimestamp(String timestamp) {
        if (timestamp == null) return false;
        try {
            Instant.parse(timestamp);
            return true;
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}
