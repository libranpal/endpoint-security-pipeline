package com.pipeline.db.mongo;

import com.mongodb.ConnectionString;
import com.mongodb.MongoClientSettings;
import com.mongodb.client.FindIterable;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.Indexes;
import com.mongodb.client.model.Sorts;
import com.pipeline.api.cursor.CursorCodec;
import com.pipeline.api.cursor.CursorPosition;
import com.pipeline.db.AlertRepository;
import com.pipeline.model.SecurityEvent;
import com.pipeline.model.dto.AlertResponse;
import com.pipeline.model.dto.CursorPage;
import org.bson.Document;
import org.bson.conversions.Bson;
import org.bson.types.ObjectId;

import java.util.ArrayList;
import java.util.List;

/**
 * MongoDB implementation of {@link AlertRepository}.
 *
 * <p>Owns its {@link MongoClient} — creates it from a connection URI and closes
 * it when the repository is closed. The connection pool is sized to
 * {@code Runtime.availableProcessors()} — the number of CPU cores bounds the
 * useful concurrency for database operations. Virtual threads are unbounded
 * (one per input file), but the pool acts as a natural throttle: when a virtual
 * thread calls {@code flush()} and all connections are busy, it parks cheaply
 * until a connection is returned. This decouples the I/O-bound read layer from
 * the database-bound write layer. In production, swapping to Elasticsearch
 * would only require a new AlertRepository implementation.
 *
 * <h3>Cursor-based pagination</h3>
 *
 * <p>Uses keyset (seek) pagination modelled after Elasticsearch's
 * {@code search_after}. Results are sorted by {@code (timestamp DESC, _id DESC)}.
 * The cursor encodes the last document's position so the next page query uses
 * an index-backed seek condition instead of {@code skip()}. This gives O(1) page
 * fetches regardless of result depth.
 *
 * <p>When the last page had duplicate timestamps, the cursor includes both
 * timestamp and {@code _id} (compound cursor). When timestamps were unique on
 * the page, only {@code _id} is stored (shorter cursor). On decode, an id-only
 * cursor triggers a single indexed {@code _id} lookup to recover the timestamp
 * before constructing the seek condition.
 *
 * <h3>Thread safety</h3>
 *
 * <p>A single instance is NOT thread-safe — the batch buffer is an ArrayList.
 * For concurrent ingestion, call {@link #newThreadLocalWriter()} to obtain a
 * lightweight per-thread writer that shares the underlying {@link MongoCollection}
 * (which IS thread-safe) but has its own batch buffer. This gives zero lock
 * contention: each virtual thread writes to its own ArrayList, and the MongoDB
 * driver handles concurrent {@code insertMany} calls internally via its
 * connection pool.
 *
 * <h3>Virtual thread pinning</h3>
 *
 * <p>This implementation assumes the MongoDB Java driver does not use
 * {@code synchronized} blocks on hot paths (connection checkout, insertMany),
 * so virtual threads will not pin their carrier threads. The MongoDB sync
 * driver 5.x uses {@code java.util.concurrent} locks internally, which is
 * safe. On Java 23+ (JEP 491) pinning on {@code synchronized} is fixed
 * entirely, so this assumption becomes irrelevant.
 */
public class MongoAlertRepository implements AlertRepository {

    private final MongoClient client;
    private final boolean ownsClient;
    private final MongoCollection<Document> collection;
    private final int batchSize;
    private final List<Document> batch;

    // Pool size = available processors. Same rationale as SqliteEventRepository:
    // the pool throttles database operations to a level the server can handle
    // efficiently, while virtual threads park cheaply when all connections are
    // busy. The carrier thread runs other virtual threads in the meantime.
    private static final int POOL_SIZE = Runtime.getRuntime().availableProcessors();

    public MongoAlertRepository(String mongoUri, String mongoDb, int batchSize) {
        MongoClientSettings settings = MongoClientSettings.builder()
                .applyConnectionString(new ConnectionString(mongoUri))
                .applyToConnectionPoolSettings(pool -> pool.maxSize(POOL_SIZE))
                .build();
        this.client = MongoClients.create(settings);
        this.ownsClient = true;
        this.batchSize = batchSize;
        this.batch = new ArrayList<>(batchSize);
        this.collection = client.getDatabase(mongoDb).getCollection("alerts");
    }

    /**
     * Internal constructor for thread-local writers. Shares the parent's
     * MongoCollection (thread-safe) but has its own batch buffer (not shared).
     * Does NOT own the MongoClient — close() flushes but skips client teardown.
     */
    private MongoAlertRepository(MongoCollection<Document> collection, int batchSize) {
        this.client = null;
        this.ownsClient = false;
        this.collection = collection;
        this.batchSize = batchSize;
        this.batch = new ArrayList<>(batchSize);
    }

    /**
     * Returns a lightweight writer that shares this repo's MongoCollection but
     * has its own batch buffer. Safe to use from a dedicated virtual thread
     * without any external synchronization — zero lock contention.
     *
     * <p>The caller must flush/close the returned writer when done. Closing it
     * flushes remaining events but does NOT close the shared MongoClient.
     */
    @Override
    public AlertRepository newThreadLocalWriter() {
        return new MongoAlertRepository(this.collection, this.batchSize);
    }

    @Override
    public void initSchema() {
        // Drop for idempotency so re-runs produce a clean state.
        // In production, we'd use upserts or handle existing data per retention policies.
        collection.drop();
        // Compound indexes aligned to query patterns using the ESR rule
        // (Equality → Sort → Range):
        //
        // 1. No filters, sort by timestamp desc, _id desc  →  { timestamp: -1, _id: -1 }
        // 2. endpoint_id + sort timestamp                   →  prefix of compound below
        // 3. min_score range + sort timestamp               →  { alert_score: 1, timestamp: -1, _id: -1 }
        // 4. endpoint_id + min_score + sort →
        //    { endpoint_id: 1, timestamp: -1, _id: -1, alert_score: 1 }
        //
        // Including _id in sort indexes supports cursor-based pagination tiebreaker.
        collection.createIndex(Indexes.compoundIndex(
                Indexes.descending("timestamp"), Indexes.descending("_id")));
        collection.createIndex(Indexes.compoundIndex(
                Indexes.ascending("alert_score"),
                Indexes.descending("timestamp"), Indexes.descending("_id")));
        collection.createIndex(Indexes.compoundIndex(
                Indexes.ascending("endpoint_id"),
                Indexes.descending("timestamp"), Indexes.descending("_id"),
                Indexes.ascending("alert_score")));
    }

    @Override
    public void save(SecurityEvent event) {
        Document doc = new Document()
                .append("timestamp", event.timestamp())
                .append("endpoint_id", event.endpointId())
                .append("event_type", event.eventType())
                .append("user_id", event.userId())
                .append("process_name", event.processName())
                .append("alert_score", event.alertScore())
                .append("alert_reason", event.alertReason());

        batch.add(doc);
        if (batch.size() >= batchSize) {
            flush();
        }
    }

    @Override
    public void flush() {
        if (batch.isEmpty()) return;
        collection.insertMany(batch);
        batch.clear();
    }

    @Override
    public CursorPage<AlertResponse> findAlerts(String endpointId, Integer minScore,
                                                 int limit, String cursor) {
        List<Bson> filters = new ArrayList<>();

        if (endpointId != null) {
            filters.add(Filters.eq("endpoint_id", endpointId));
        }
        if (minScore != null) {
            filters.add(Filters.gte("alert_score", minScore));
        }

        // Apply cursor seek condition — skip past the previous page's last item
        if (cursor != null && !cursor.isBlank()) {
            filters.add(buildSeekCondition(cursor));
        }

        int effectiveLimit = limit > 0 ? limit : DEFAULT_QUERY_LIMIT;

        FindIterable<Document> query = filters.isEmpty()
                ? collection.find()
                : collection.find(Filters.and(filters));

        // Compound sort: timestamp desc, _id desc for deterministic ordering
        query.sort(Sorts.orderBy(Sorts.descending("timestamp"), Sorts.descending("_id")))
                .limit(effectiveLimit);

        List<Document> docs = new ArrayList<>();
        for (Document doc : query) {
            docs.add(doc);
        }

        List<AlertResponse> results = docs.stream()
                .map(this::toAlertResponse)
                .toList();

        String nextCursor = buildNextCursor(docs, effectiveLimit);

        return new CursorPage<>(results, nextCursor);
    }

    @Override
    public void close() {
        flush();
        if (ownsClient && client != null) {
            client.close();
        }
    }

    // --- Cursor helpers ---

    /**
     * Builds a seek condition from the cursor. For compound cursors (timestamp + id),
     * seeks past (timestamp, _id) directly. For id-only cursors, looks up the
     * document's timestamp first, then constructs the same compound seek.
     */
    private Bson buildSeekCondition(String cursor) {
        CursorPosition pos = CursorCodec.decode(cursor);
        ObjectId cursorId = new ObjectId(pos.id());

        String timestamp;
        if (pos.hasTimestamp()) {
            timestamp = pos.timestamp();
        } else {
            // ID-only cursor: recover the timestamp via an indexed _id lookup
            Document cursorDoc = collection.find(Filters.eq("_id", cursorId))
                    .projection(new Document("timestamp", 1))
                    .first();
            if (cursorDoc == null) {
                throw new IllegalArgumentException("Invalid cursor: referenced document not found");
            }
            timestamp = cursorDoc.getString("timestamp");
        }

        // Seek past (timestamp DESC, _id DESC):
        //   timestamp < cursorTs  OR  (timestamp == cursorTs AND _id < cursorId)
        return Filters.or(
                Filters.lt("timestamp", timestamp),
                Filters.and(
                        Filters.eq("timestamp", timestamp),
                        Filters.lt("_id", cursorId)
                )
        );
    }

    /**
     * Builds the next cursor from the last document in the result set.
     * Returns null when there are no more pages (fewer results than limit).
     *
     * <p>When the last document's timestamp appears more than once in the page,
     * includes both timestamp and _id (compound cursor). Otherwise, encodes
     * just the _id (shorter cursor, requires a lookup on decode).
     */
    private String buildNextCursor(List<Document> docs, int limit) {
        if (docs.isEmpty() || docs.size() < limit) {
            return null; // no more pages
        }

        Document lastDoc = docs.getLast();
        String lastTs = lastDoc.getString("timestamp");
        String lastId = lastDoc.getObjectId("_id").toHexString();

        // Check if the last item's timestamp appears more than once on this page
        boolean hasDuplicateTimestamps = docs.stream()
                .filter(d -> lastTs.equals(d.getString("timestamp")))
                .count() > 1;

        return CursorCodec.encode(lastTs, lastId, hasDuplicateTimestamps);
    }

    private AlertResponse toAlertResponse(Document doc) {
        return new AlertResponse(
                doc.getString("timestamp"),
                doc.getString("endpoint_id"),
                doc.getString("event_type"),
                doc.getString("user_id"),
                doc.getString("process_name"),
                doc.getInteger("alert_score"),
                doc.getString("alert_reason")
        );
    }
}
