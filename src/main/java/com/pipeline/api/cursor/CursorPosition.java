package com.pipeline.api.cursor;

/**
 * Decoded cursor position. Contains the MongoDB {@code _id} of the last seen document
 * and optionally its timestamp (included when duplicate timestamps require a compound
 * tiebreaker).
 *
 * @param timestamp the sort-key timestamp (null for id-only cursors where timestamps were unique)
 * @param id        the hex string of the MongoDB ObjectId
 */
public record CursorPosition(String timestamp, String id) {

    /** Returns true if this is a compound cursor (timestamp + id). */
    public boolean hasTimestamp() {
        return timestamp != null;
    }
}
