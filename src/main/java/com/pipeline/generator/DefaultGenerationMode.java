package com.pipeline.generator;

import com.pipeline.model.SecurityEvent;
import com.pipeline.writer.EventWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Single-threaded generation mode that maintains event ordering by timestamp.
 *
 * <p>Simulates a sequential event stream — each event is generated, normalized,
 * and written before the next. Caller-controlled flush at a fixed interval.
 * A 10ms sleep between events throttles throughput to a realistic rate.
 *
 * <p>In the real world, we would write to a Kinesis stream so that we can come
 * off as quickly as possible. However, for this exercise we write directly to
 * the configured writer and flush based on a fixed interval.
 */
public class DefaultGenerationMode implements GenerationMode {

    private static final Logger logger = LoggerFactory.getLogger(DefaultGenerationMode.class);
    private static final long SLEEP_MS = 10;
    private static final int FLUSH_INTERVAL = 100;

    private final EventWriter writer;
    private final AtomicBoolean running = new AtomicBoolean(true);

    public DefaultGenerationMode(EventWriter writer) {
        this.writer = writer;
    }

    @Override
    public void execute(Supplier<Optional<SecurityEvent>> eventSupplier) throws IOException {
        long count = 0;

        try {
            while (running.get()) {
                var event = eventSupplier.get();
                if (event.isEmpty()) continue;

                writer.write(event.get());
                count++;

                if (count % FLUSH_INTERVAL == 0) {
                    writer.flush();
                    logger.info("Events written: {}", count);
                }

                try {
                    Thread.sleep(SLEEP_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    running.set(false);
                }
            }
        } finally {
            writer.flush();
        }
    }

    @Override
    public void stop() {
        running.set(false);
    }

    @Override
    public void close() throws IOException {
        writer.close();
    }
}
