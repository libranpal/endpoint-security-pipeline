package com.pipeline.model.dto;

import java.util.List;

/**
 * A page of results with an opaque cursor for fetching the next page.
 * When {@code nextCursor} is null, there are no more pages.
 *
 * @param data       the items on this page
 * @param nextCursor Base64-encoded cursor for the next page (null = last page)
 */
public record CursorPage<T>(List<T> data, String nextCursor) {}
