package com.pipeline.api.services;

import com.pipeline.api.facades.AlertService;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;

/**
 * Validates incoming alert query parameters and delegates to {@link AlertService}
 * for business logic. Knows nothing about HTTP or database specifics.
 */
public class AlertQueryService {

    private final AlertService alertService;

    public AlertQueryService(AlertService alertService) {
        this.alertService = alertService;
    }

    /**
     * Validates filters and pagination cursor, then returns alerts matching the criteria.
     * Pass cursor=null for the first page; subsequent pages use the {@code next_cursor}
     * value from the previous response.
     */
    public CursorPage<AlertResponse> getAlerts(String endpointId, Integer minScore,
                                                int limit, String cursor) throws Exception {
        if (minScore != null && (minScore < 0 || minScore > 100)) {
            throw new IllegalArgumentException("min_score must be between 0 and 100");
        }
        if (limit < 0) {
            throw new IllegalArgumentException("limit must be non-negative");
        }
        return alertService.getAlerts(endpointId, minScore, limit, cursor);
    }
}
