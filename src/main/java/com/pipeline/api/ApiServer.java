package com.pipeline.api;

import com.pipeline.api.services.AlertQueryService;
import com.pipeline.api.facades.AlertService;
import com.pipeline.api.services.EventQueryService;
import com.pipeline.api.facades.EventService;
import com.pipeline.auth.AuthConstants;
import com.pipeline.auth.AuthException;
import com.pipeline.auth.AuthFilter;
import com.pipeline.auth.Role;
import com.pipeline.auth.TokenGenerator;
import com.pipeline.model.dto.CursorPage;
import com.pipeline.model.dto.ErrorResponse;
import com.pipeline.model.dto.PaginatedResponse;
import com.pipeline.db.RepositoryFactory;
import io.javalin.Javalin;
import io.javalin.http.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.SQLException;

/**
 * RESTful API server for querying event and alert data.
 * All endpoints require JWT authentication. Role-based authorization is declared per route.
 */
public class ApiServer {

    private static final Logger logger = LoggerFactory.getLogger(ApiServer.class);

    private static final String DEFAULT_SQLITE_PATH = "pipeline.db";
    private static final String DEFAULT_MONGO_URI = "mongodb://localhost:27017";
    private static final String DEFAULT_MONGO_DB = "pipeline";
    private static final int DEFAULT_PORT = 7070;

    private final Javalin app;
    private final EventQueryService eventQueryService;
    private final AlertQueryService alertQueryService;

    public ApiServer(EventQueryService eventQueryService, AlertQueryService alertQueryService,
                     AuthFilter authFilter) {
        this.eventQueryService = eventQueryService;
        this.alertQueryService = alertQueryService;

        this.app = Javalin.create()
                // Authentication + authorization: runs only for matched routes
                .beforeMatched(ctx -> {
                    authFilter.authenticate(ctx);
                    var routeRoles = ctx.routeRoles();
                    if (!routeRoles.isEmpty()) {
                        Role userRole = ctx.attribute("role");
                        if (userRole == null || !routeRoles.contains(userRole)) {
                            throw new AuthException(403, "Forbidden: insufficient role");
                        }
                    }
                })
                // Audit logging — runs after every matched request completes
                .afterMatched(ctx -> {
                    Role role = ctx.attribute("role");
                    String subject = ctx.attribute("subject");
                    logger.info("API {} {} → {} | user={} role={}",
                            ctx.method(), ctx.path(), ctx.status(),
                            subject != null ? subject : "-",
                            role != null ? role : "-");
                })
                // Routes with role declarations
                .get("/api/v1/summary/{endpoint_id}", this::handleSummary, Role.ANALYST, Role.ADMIN)
                .get("/api/v1/alerts", this::handleAlerts, Role.ADMIN)
                // Exception handlers — order matters: most specific first
                .exception(AuthException.class, (e, ctx) -> {
                    logger.warn("AUTH {} {} → {} | reason={}",
                            ctx.method(), ctx.path(), e.status(), e.getMessage());
                    ctx.status(e.status()).json(new ErrorResponse(e.getMessage()));
                })
                .exception(NumberFormatException.class, (e, ctx) -> {
                    ctx.status(400).json(new ErrorResponse("Bad request: " + e.getMessage()));
                })
                .exception(IllegalArgumentException.class, (e, ctx) -> {
                    ctx.status(400).json(new ErrorResponse(e.getMessage()));
                })
                .exception(SQLException.class, (e, ctx) -> {
                    ctx.status(500).json(new ErrorResponse("Internal server error"));
                })
                .exception(Exception.class, (e, ctx) -> {
                    ctx.status(500).json(new ErrorResponse("Internal server error"));
                });
    }

    public void start(int port) {
        app.start(port);
    }

    public void stop() {
        app.stop();
    }

    /**
     * For testing — returns the Javalin instance.
     */
    Javalin app() {
        return app;
    }

    private void handleSummary(Context ctx) throws Exception {
        String endpointId = ctx.pathParam("endpoint_id");

        var summary = eventQueryService.getSummary(endpointId);
        if (summary.isEmpty()) {
            ctx.status(404).json(new ErrorResponse("No events found for endpoint: " + endpointId));
            return;
        }

        ctx.json(summary.get());
    }

    private void handleAlerts(Context ctx) throws Exception {
        String endpointId = ctx.queryParam("endpoint_id");
        if (endpointId != null && endpointId.isBlank()) {
            endpointId = null;
        }

        Integer minScore = null;
        String minScoreParam = ctx.queryParam("min_score");
        if (minScoreParam != null) {
            minScore = Integer.parseInt(minScoreParam);
        }

        int limit = 0;
        String limitParam = ctx.queryParam("limit");
        if (limitParam != null) {
            limit = Integer.parseInt(limitParam);
        }

        String cursor = ctx.queryParam("cursor");

        CursorPage<com.pipeline.model.dto.AlertResponse> page =
                alertQueryService.getAlerts(endpointId, minScore, limit, cursor);
        int effectiveLimit = limit > 0 ? limit : com.pipeline.db.AlertRepository.DEFAULT_QUERY_LIMIT;
        ctx.json(new PaginatedResponse<>(page.data(), effectiveLimit, page.nextCursor()));
    }

    // --- CLI entry point ---

    public static void main(String[] args) throws Exception {
        String sqlitePath = DEFAULT_SQLITE_PATH;
        String mongoUri = DEFAULT_MONGO_URI;
        String keystorePath = AuthConstants.DEFAULT_KEYSTORE_PATH;
        String keystorePassword = AuthConstants.DEFAULT_KEYSTORE_PASSWORD;
        int port = DEFAULT_PORT;
        boolean dpop = false;

        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--db", "-d" -> sqlitePath = args[++i];
                    case "--mongo-uri" -> mongoUri = args[++i];
                    case "--port" -> port = Integer.parseInt(args[++i]);
                    case "--keystore", "-ks" -> keystorePath = args[++i];
                    case "--password", "-p" -> keystorePassword = args[++i];
                    case "--dpop" -> dpop = true;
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
        } catch (NumberFormatException e) {
            logger.error("--port must be a number");
            printUsage();
            return;
        }

        // RepositoryFactory encapsulates all database wiring (HikariCP, MongoClient,
        // repository implementations). The API layer only sees interfaces.
        RepositoryFactory repos = new RepositoryFactory(sqlitePath, mongoUri, DEFAULT_MONGO_DB, 0);

        EventService eventService = new EventService(repos.eventRepository());
        AlertService alertService = new AlertService(repos.alertRepository());
        EventQueryService eventQueryService = new EventQueryService(eventService);
        AlertQueryService alertQueryService = new AlertQueryService(alertService);

        var publicKey = TokenGenerator.loadPublicKey(keystorePath, keystorePassword, AuthConstants.DEFAULT_KEY_ALIAS);
        AuthFilter authFilter = AuthFilter.create(publicKey, dpop);
        ApiServer server = new ApiServer(eventQueryService, alertQueryService, authFilter);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                server.stop();
            } catch (Exception e) {
                logger.error("Error stopping server: {}", e.getMessage());
            }
            try {
                repos.close();
            } catch (Exception e) {
                logger.error("Error closing repositories: {}", e.getMessage());
            }
            logger.info("API server stopped.");
        }));

        server.start(port);

        logger.info("=== API Server ===");
        logger.info("  Port:     {}", port);
        logger.info("  SQLite:   {}", sqlitePath);
        logger.info("  MongoDB:  {}", mongoUri);
        logger.info("  Auth:     RS256 JWT{}", dpop ? " + DPoP" : "");
        logger.info("Endpoints (require Authorization: {} <token>):", dpop ? "DPoP" : "Bearer");
        logger.info("  GET /api/v1/summary/{endpoint_id}  [analyst, admin]");
        logger.info("  GET /api/v1/alerts?endpoint_id=...&min_score=...&limit=...&cursor=...  [admin only]");
    }

    private static void printUsage() {
        logger.info("""
                Usage: java -jar pipeline.jar serve [options]

                Options:
                  -d, --db              SQLite database path (default: {})
                      --mongo-uri       MongoDB connection URI (default: mongodb://localhost:27017)
                      --port            Server port (default: {})
                  -ks, --keystore <path> PKCS12 keystore for JWT verification (default: {} from classpath)
                  -p, --password <pass>  Keystore password (default: {})
                      --dpop            Require DPoP proof-of-possession on all requests
                  -h, --help            Show this help message""",
                DEFAULT_SQLITE_PATH, DEFAULT_PORT,
                AuthConstants.DEFAULT_KEYSTORE_PATH, AuthConstants.DEFAULT_KEYSTORE_PASSWORD);
    }
}
