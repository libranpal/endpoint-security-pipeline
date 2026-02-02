package com.pipeline;

import com.pipeline.api.ApiServer;
import com.pipeline.auth.dpop.DPopProofGenerator;
import com.pipeline.auth.TokenGenerator;
import com.pipeline.generator.EventGenerator;
import com.pipeline.ingest.DataIngestor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class Main {

    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printUsage();
            return;
        }

        String command = args[0];
        // Strip the first arg (command) and pass the rest to the subcommand
        String[] subArgs = java.util.Arrays.copyOfRange(args, 1, args.length);

        switch (command) {
            case "generate" -> EventGenerator.main(subArgs);
            case "ingest" -> DataIngestor.main(subArgs);
            case "serve" -> ApiServer.main(subArgs);
            case "token" -> TokenGenerator.main(subArgs);
            case "dpop-proof" -> DPopProofGenerator.main(subArgs);
            default -> {
                logger.error("Unknown command: {}", command);
                printUsage();
            }
        }
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -jar pipeline.jar <command> [options]

                Commands:
                  generate    Generate mock security events to JSONL file
                  ingest      Load JSONL events into SQLite and MongoDB
                  serve       Start the REST API server
                  token       Generate a signed JWT access token
                  dpop-proof  Generate a DPoP proof for a specific request

                Run '<command> --help' for command-specific options.""");
    }
}
