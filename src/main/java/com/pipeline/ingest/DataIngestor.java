package com.pipeline.ingest;

import com.pipeline.db.RepositoryFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads the JSONL output from Part 1 and routes events to the appropriate store:
 * - Non-alert events → EventRepository (SQLite)
 * - Alert events → AlertRepository (MongoDB)
 *
 * <p>Uses repository interfaces so the underlying databases can be swapped
 * without changing any ingestion logic. The ingestion strategy is selected
 * via {@link IngestionMode}:
 * <ul>
 *   <li>Default — serial, ordered, single-file input</li>
 *   <li>Advanced ({@code --advanced}) — parallel virtual threads, directory of files</li>
 * </ul>
 */
public class DataIngestor {

    private static final Logger logger = LoggerFactory.getLogger(DataIngestor.class);

    private static final String DEFAULT_INPUT_PATH = "events.jsonl";
    private static final String DEFAULT_SQLITE_PATH = "pipeline.db";
    private static final String DEFAULT_MONGO_URI = "mongodb://localhost:27017";
    private static final String DEFAULT_MONGO_DB = "pipeline";
    private static final int BATCH_SIZE = 500;

    public static void main(String[] args) {
        String inputFile = DEFAULT_INPUT_PATH;
        String sqlitePath = DEFAULT_SQLITE_PATH;
        String mongoUri = DEFAULT_MONGO_URI;
        boolean advanced = false;

        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--input", "-i" -> inputFile = args[++i];
                    case "--db", "-d" -> sqlitePath = args[++i];
                    case "--mongo-uri", "-m" -> mongoUri = args[++i];
                    case "--advanced" -> advanced = true;
                    case "--help", "-h" -> {
                        printUsage();
                        return;
                    }
                    default -> {
                        logger.error("Unknown option: {}", args[i]);
                        printUsage();
                        return;
                    }
                }
            }
        } catch (ArrayIndexOutOfBoundsException e) {
            logger.error("Missing value for argument");
            printUsage();
            return;
        }

        Path inputPath = Path.of(inputFile);

        if (advanced) {
            if (!Files.isDirectory(inputPath)) {
                logger.error("Advanced mode requires a directory of .jsonl files: {}", inputPath.toAbsolutePath());
                return;
            }
        } else {
            if (!Files.exists(inputPath)) {
                logger.error("Input file does not exist: {}", inputPath.toAbsolutePath());
                return;
            }
        }

        // Create mode — the only branching point. Everything below is unified.
        IngestionMode mode = advanced
                ? new ParallelIngestionMode()
                : new DefaultIngestionMode();

        if (advanced) {
            logger.info("=== Data Ingestor (Advanced Mode) ===");
            logger.info("  Input dir: {}", inputPath.toAbsolutePath());
            logger.info("  NOTE: No ordering guarantee — timestamps interleaved across files.");
        } else {
            logger.info("=== Data Ingestor ===");
            logger.info("  Input:    {}", inputPath.toAbsolutePath());
        }
        logger.info("  SQLite:   {}", sqlitePath);
        logger.info("  MongoDB:  {}", mongoUri);

        try (RepositoryFactory repos = new RepositoryFactory(
                sqlitePath, mongoUri, DEFAULT_MONGO_DB, BATCH_SIZE)) {
            mode.execute(inputPath, repos.eventRepository(), repos.alertRepository());
        } catch (Exception e) {
            logger.error("Ingestion failed: {}", e.getMessage(), e);
        }
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -cp ... com.pipeline.ingest.DataIngestor [options]

                Options:
                  -i, --input     Input JSONL file or directory (default: {})
                  -d, --db        SQLite database path (default: {})
                  -m, --mongo-uri MongoDB connection URI (default: {})
                  --advanced      Parallel ingestion: reads directory of .jsonl files concurrently
                  -h, --help      Show this help message""",
                DEFAULT_INPUT_PATH, DEFAULT_SQLITE_PATH, DEFAULT_MONGO_URI);
    }
}
