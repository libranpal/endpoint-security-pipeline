package com.pipeline.generator;

import com.pipeline.model.SecurityEvent;
import com.pipeline.writer.EventWriter;
import com.pipeline.writer.ShardedEventWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * High-throughput generation mode using platform threads and sharded output.
 *
 * <p>Each thread writes to its own shard via
 * {@link ShardedEventWriter#shardWriter(int)}. No sleep between events —
 * pure throughput mode. Timestamps are NOT globally ordered across shards;
 * the database layer handles ordering at query time.
 *
 * <h3>Why platform threads instead of virtual threads</h3>
 *
 * <p>Event generation is CPU-bound: random number generation, string building,
 * JSON serialization, and brief disk writes. The thread count equals
 * {@code availableProcessors()} — one shard per core. Virtual threads provide
 * no benefit here because there is no blocking I/O for the scheduler to
 * exploit: each thread stays mounted on its carrier for the entire loop,
 * making it functionally identical to a platform thread. A fixed platform
 * thread pool communicates this intent clearly and avoids the misleading
 * suggestion that we expect many threads parked on I/O.
 *
 * <p>Contrast with {@link com.pipeline.ingest.ParallelIngestionMode}, which
 * uses virtual threads correctly: hundreds of file-reader threads spend most
 * of their time blocked on I/O (file reads, database pool checkout), so
 * virtual threads multiplex efficiently onto a small number of carriers.
 *
 * <p>This simulates a Kinesis-like architecture where multiple producers
 * write to independent shards for maximum write throughput.
 */
public class ParallelGenerationMode implements GenerationMode {

    private static final Logger logger = LoggerFactory.getLogger(ParallelGenerationMode.class);
    private static final int LOG_INTERVAL = 100;

    private final ShardedEventWriter shardedWriter;
    private final int numThreads;
    private final AtomicBoolean running = new AtomicBoolean(true);

    public ParallelGenerationMode(ShardedEventWriter shardedWriter, int numThreads) {
        this.shardedWriter = shardedWriter;
        this.numThreads = numThreads;
    }

    @Override
    public void execute(Supplier<Optional<SecurityEvent>> eventSupplier) throws IOException {
        AtomicLong totalCount = new AtomicLong(0);
        CountDownLatch threadsDone = new CountDownLatch(numThreads);

        // Fixed platform thread pool — one thread per shard, bounded by cores.
        // See class javadoc for why virtual threads are not used here.
        ExecutorService executor = Executors.newFixedThreadPool(numThreads);
        try {
            for (int i = 0; i < numThreads; i++) {
                final int shardId = i;
                final EventWriter shardWriter = shardedWriter.shardWriter(shardId);

                var unused = executor.submit(() -> {
                    long localCount = 0;
                    try {
                        while (running.get()) {
                            var event = eventSupplier.get();
                            if (event.isEmpty()) continue;

                            shardWriter.write(event.get());
                            localCount++;

                            if (localCount % LOG_INTERVAL == 0) {
                                logger.info("Shard {} events written: {}", shardId, localCount);
                            }
                        }
                    } catch (IOException e) {
                        logger.error("Shard {} write error: {}", shardId, e.getMessage());
                    } finally {
                        try {
                            shardWriter.flush();
                        } catch (IOException e) {
                            logger.error("Shard {} flush error: {}", shardId, e.getMessage());
                        }
                        totalCount.addAndGet(localCount);
                        threadsDone.countDown();
                    }
                });
            }

            try {
                threadsDone.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            logger.info("All shards stopped. Total events generated: {}", totalCount.get());
        } finally {
            executor.shutdown();
        }
    }

    @Override
    public void stop() {
        running.set(false);
    }

    @Override
    public void close() throws IOException {
        shardedWriter.close();
    }
}
