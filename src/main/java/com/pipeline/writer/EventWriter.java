package com.pipeline.writer;

import com.pipeline.model.SecurityEvent;

import java.io.IOException;

/**
 * Abstraction for writing normalized events to an output format.
 * Allows swapping between JSONL, CSV, or other formats.
 */
public interface EventWriter extends AutoCloseable {

    void write(SecurityEvent event) throws IOException;

    void flush() throws IOException;

    @Override
    void close() throws IOException;
}
