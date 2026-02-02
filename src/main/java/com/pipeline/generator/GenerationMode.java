package com.pipeline.generator;

import com.pipeline.model.SecurityEvent;

import java.io.IOException;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Strategy for how events are generated and written. Encapsulates both
 * the writer and the execution model (threading, flush, sleep).
 *
 * <p>Each implementation owns its own lifecycle: {@link #execute} runs the
 * generation loop, {@link #stop} signals it to exit, and {@link #close}
 * releases underlying resources. The caller does not need to manage or
 * share any mutable state with the mode.
 *
 * <ul>
 *   <li>{@link DefaultGenerationMode} — single-threaded, ordered, caller-controlled flush</li>
 *   <li>{@link ParallelGenerationMode} — platform threads, sharded output, throughput-optimized</li>
 * </ul>
 */
public interface GenerationMode extends AutoCloseable {

    /**
     * Runs the generation loop using the provided event supplier.
     * Implementations control threading, flush strategy, and pacing.
     * Returns when {@link #stop()} is called or the loop exits naturally.
     *
     * @param eventSupplier produces normalized events (empty if filtered)
     */
    void execute(Supplier<Optional<SecurityEvent>> eventSupplier) throws IOException;

    /**
     * Signals the generation loop to stop. The loop will exit on the next
     * iteration check. This method is safe to call from any thread
     * (e.g., a shutdown hook).
     */
    void stop();

    @Override
    void close() throws IOException;
}
