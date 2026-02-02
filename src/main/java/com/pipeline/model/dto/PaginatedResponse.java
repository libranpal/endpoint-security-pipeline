package com.pipeline.model.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * Cursor-paginated API response wrapper. Uses opaque cursors instead of
 * offset-based pagination for O(1) page fetches regardless of depth.
 *
 * <p>When {@code next_cursor} is null, there are no more pages.
 * Clients pass the cursor back as {@code ?cursor=<value>} to fetch the next page.
 */
public record PaginatedResponse<T>(
        List<T> data,
        int limit,
        @JsonProperty("next_cursor") @JsonInclude(JsonInclude.Include.ALWAYS) String nextCursor,
        int count
) {
    public PaginatedResponse(List<T> data, int limit, String nextCursor) {
        this(data, limit, nextCursor, data.size());
    }
}
