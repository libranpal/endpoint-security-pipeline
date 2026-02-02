package com.pipeline.api.facades;

import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;
import com.pipeline.db.AlertRepository;

/**
 * Business logic facade for alert operations. Orchestrates repository calls
 * and builds domain responses. Knows nothing about HTTP or input validation.
 */
public class AlertService {

    private final AlertRepository alertRepository;

    public AlertService(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    /**
     * Returns a cursor-paginated page of alerts filtered by optional endpoint_id
     * and min_score. Pagination is controlled by limit (0 = default) and an
     * opaque cursor (null = first page).
     */
    public CursorPage<AlertResponse> getAlerts(String endpointId, Integer minScore,
                                                int limit, String cursor) throws Exception {
        return alertRepository.findAlerts(endpointId, minScore, limit, cursor);
    }
}
