package com.pipeline.api.cursor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Encodes and decodes opaque pagination cursors using URL-safe Base64.
 *
 * <p>Cursor format follows the Elasticsearch {@code search_after} pattern:
 * <ul>
 *   <li><b>Compound cursor</b> — when the last page contained duplicate timestamps,
 *       both timestamp and {@code _id} are needed to uniquely identify the resume
 *       position: {@code Base64({"ts":"...","id":"..."})}</li>
 *   <li><b>ID-only cursor</b> — when timestamps on the page were unique, the
 *       {@code _id} alone identifies the position:
 *       {@code Base64({"id":"..."})}</li>
 * </ul>
 *
 * <p>The cursor is opaque to API clients — they receive it from {@code next_cursor}
 * and pass it back as the {@code cursor} query parameter.
 */
public final class CursorCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private CursorCodec() {} // utility class

    /**
     * Encodes a cursor position as a URL-safe Base64 string (no padding).
     *
     * @param timestamp        the timestamp of the last document
     * @param id               the hex ObjectId of the last document
     * @param includeTimestamp  true if duplicate timestamps require a compound cursor
     * @return Base64-encoded cursor string
     */
    public static String encode(String timestamp, String id, boolean includeTimestamp) {
        ObjectNode node = MAPPER.createObjectNode();
        if (includeTimestamp) {
            node.put("ts", timestamp);
        }
        node.put("id", id);

        String json = node.toString();
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Decodes a Base64 cursor string into a {@link CursorPosition}.
     *
     * @param cursor the opaque cursor string from the client
     * @return decoded position with optional timestamp
     * @throws IllegalArgumentException if the cursor is malformed
     */
    public static CursorPosition decode(String cursor) {
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(cursor);
            JsonNode node = MAPPER.readTree(new String(bytes, StandardCharsets.UTF_8));

            JsonNode idNode = node.get("id");
            if (idNode == null || idNode.isNull()) {
                throw new IllegalArgumentException("Cursor missing required 'id' field");
            }
            String id = idNode.asText();

            String timestamp = null;
            JsonNode tsNode = node.get("ts");
            if (tsNode != null && !tsNode.isNull()) {
                timestamp = tsNode.asText();
            }

            return new CursorPosition(timestamp, id);
        } catch (IllegalArgumentException e) {
            // Preserve our own validation messages (e.g., "Cursor missing required 'id' field")
            // but wrap external ones (e.g., Base64 "Illegal base64 character") with context
            if (e.getMessage() != null && e.getMessage().startsWith("Cursor")) {
                throw e;
            }
            throw new IllegalArgumentException("Invalid cursor format", e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid cursor format", e);
        }
    }
}
