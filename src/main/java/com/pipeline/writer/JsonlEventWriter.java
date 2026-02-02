package com.pipeline.writer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pipeline.model.SecurityEvent;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Writes events as line-delimited JSON (JSONL). Uses a BufferedWriter for throughput,
 * so writes are not immediately durable — events buffered since the last flush()
 * will be lost on an unclean shutdown (e.g., kill -9, power loss).
 * The caller is responsible for calling flush() at appropriate intervals.
 */
public class JsonlEventWriter implements EventWriter {

    private final BufferedWriter writer;
    private final ObjectMapper mapper;

    public JsonlEventWriter(Path outputPath) throws IOException {
        this.writer = Files.newBufferedWriter(outputPath,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND);
        this.mapper = new ObjectMapper();
    }

    @Override
    public void write(SecurityEvent event) throws IOException {
        // Using writeValueAsString rather than mapper.writeValue(writer, event) intentionally.
        // The latter streams JSON field-by-field into the writer, which is more memory efficient
        // but produces multiple write() calls per event. writeValueAsString builds the full
        // string first, giving us a single write() call per event — reducing the risk of
        // partial lines if the writer is closed mid-write during shutdown.
        writer.write(mapper.writeValueAsString(event));
        writer.newLine();
    }

    @Override
    public void flush() throws IOException {
        writer.flush();
    }

    @Override
    public void close() throws IOException {
        writer.flush();
        writer.close();
    }
}
