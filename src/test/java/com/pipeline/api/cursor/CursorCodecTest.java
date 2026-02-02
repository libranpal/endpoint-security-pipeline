package com.pipeline.api.cursor;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link CursorCodec} — verifies encoding, decoding,
 * compound vs. id-only cursor formats, and error handling.
 */
class CursorCodecTest {

    // --- Compound cursor (timestamp + id) ---

    @Test
    void encodeCompoundCursorIncludesTimestampAndId() {
        String cursor = CursorCodec.encode("2026-01-30T12:00:00Z", "679a1234abcdef012345", true);

        assertNotNull(cursor);
        assertFalse(cursor.isBlank());

        // Decode and verify
        CursorPosition pos = CursorCodec.decode(cursor);
        assertEquals("2026-01-30T12:00:00Z", pos.timestamp());
        assertEquals("679a1234abcdef012345", pos.id());
        assertTrue(pos.hasTimestamp());
    }

    @Test
    void compoundCursorRoundTrips() {
        String ts = "2026-01-30T14:30:00Z";
        String id = "aabbccddeeff00112233";

        String encoded = CursorCodec.encode(ts, id, true);
        CursorPosition decoded = CursorCodec.decode(encoded);

        assertEquals(ts, decoded.timestamp());
        assertEquals(id, decoded.id());
    }

    // --- ID-only cursor ---

    @Test
    void encodeIdOnlyCursorOmitsTimestamp() {
        String cursor = CursorCodec.encode("2026-01-30T12:00:00Z", "679a1234abcdef012345", false);

        CursorPosition pos = CursorCodec.decode(cursor);
        assertNull(pos.timestamp(), "ID-only cursor should have null timestamp");
        assertEquals("679a1234abcdef012345", pos.id());
        assertFalse(pos.hasTimestamp());
    }

    @Test
    void idOnlyCursorRoundTrips() {
        String id = "deadbeef12345678abcd";

        String encoded = CursorCodec.encode("ignored-ts", id, false);
        CursorPosition decoded = CursorCodec.decode(encoded);

        assertNull(decoded.timestamp());
        assertEquals(id, decoded.id());
    }

    // --- Base64 format verification ---

    @Test
    void encodedCursorIsUrlSafeBase64() {
        String cursor = CursorCodec.encode("2026-01-30T12:00:00Z", "abcdef0123456789abcd", true);

        // URL-safe Base64 should not contain +, /, or = (padding removed)
        assertFalse(cursor.contains("+"), "Should use URL-safe encoding (no '+')");
        assertFalse(cursor.contains("/"), "Should use URL-safe encoding (no '/')");
        assertFalse(cursor.endsWith("="), "Should not have padding");

        // Should be decodable
        byte[] bytes = Base64.getUrlDecoder().decode(cursor);
        String json = new String(bytes, StandardCharsets.UTF_8);
        assertTrue(json.contains("\"id\""), "Decoded JSON should contain 'id' field");
    }

    @Test
    void compoundCursorDecodestoJsonWithBothFields() {
        String cursor = CursorCodec.encode("2026-01-30T12:00:00Z", "abcdef0123456789abcd", true);

        byte[] bytes = Base64.getUrlDecoder().decode(cursor);
        String json = new String(bytes, StandardCharsets.UTF_8);

        assertTrue(json.contains("\"ts\""), "Compound cursor JSON should contain 'ts' field");
        assertTrue(json.contains("\"id\""), "Compound cursor JSON should contain 'id' field");
    }

    @Test
    void idOnlyCursorDecodesToJsonWithoutTimestamp() {
        String cursor = CursorCodec.encode("2026-01-30T12:00:00Z", "abcdef0123456789abcd", false);

        byte[] bytes = Base64.getUrlDecoder().decode(cursor);
        String json = new String(bytes, StandardCharsets.UTF_8);

        assertFalse(json.contains("\"ts\""), "ID-only cursor JSON should NOT contain 'ts' field");
        assertTrue(json.contains("\"id\""), "ID-only cursor JSON should contain 'id' field");
    }

    // --- Error handling ---

    @Test
    void decodeThrowsForGarbageInput() {
        assertThrows(IllegalArgumentException.class,
                () -> CursorCodec.decode("not-valid-base64!!"));
    }

    @Test
    void decodeThrowsForValidBase64ButInvalidJson() {
        String garbage = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("not json".getBytes(StandardCharsets.UTF_8));

        assertThrows(IllegalArgumentException.class,
                () -> CursorCodec.decode(garbage));
    }

    @Test
    void decodeThrowsForJsonMissingIdField() {
        String noId = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"ts\":\"2026-01-30T12:00:00Z\"}".getBytes(StandardCharsets.UTF_8));

        assertThrows(IllegalArgumentException.class,
                () -> CursorCodec.decode(noId));
    }

    @Test
    void decodeThrowsForEmptyString() {
        assertThrows(IllegalArgumentException.class,
                () -> CursorCodec.decode(""));
    }
}
