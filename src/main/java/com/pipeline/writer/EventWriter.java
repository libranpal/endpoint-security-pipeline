package com.pipeline.writer;

import com.pipeline.model.SecurityEvent;

import java.io.IOException;

/**
 * Abstraction for writing normalized events to an output format.
 * Allows swapping between JSONL, CSV, or other formats.
 */
public interface EventWriter extends AutoCloseable {

    /**
     * Writes a single event to the output. The event may be buffered
     * internally — call {@link #flush()} to guarantee persistence.
     *
     * @param event the normalized event to write
     * @throws IOException if the underlying I/O operation fails
     */
    void write(SecurityEvent event) throws IOException;

    /**
     * Flushes any buffered events to the underlying output.
     *
     * @throws IOException if the underlying I/O operation fails
     */
    void flush() throws IOException;

    /**
     * Flushes remaining buffered events and releases underlying resources.
     *
     * @throws IOException if the underlying I/O operation fails
     */
    @Override
    void close() throws IOException;
}
