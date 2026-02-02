# Endpoint Security Pipeline

A simulated endpoint data pipeline and secure API service for collecting, processing, storing, and querying security event data.

## Tech Stack

- **Language:** Java 22
- **Build:** Maven
- **Relational Store:** SQLite (via JDBC)
- **NoSQL Store:** MongoDB (via Docker)
- **API Framework:** Javalin 6
- **Auth:** RS256 JWT + RBAC, optional DPoP (RFC 9449), via nimbus-jose-jwt

## Prerequisites

- Java 22+
- Maven 3.9+
- Docker (for MongoDB)

## Setup & Build

```bash
# Start MongoDB
docker compose up -d

# Build the project (runs checkstyle + Error Prone + tests)
mvn clean package -q
```

## Quick Start

End-to-end walkthrough: generate events, ingest into databases, start the API, and query it.

```bash
# 1. Generate events (~30 seconds of data, then Ctrl+C)
java -jar target/endpoint-security-pipeline-1.0.0.jar generate -o events.jsonl

# 2. Ingest into SQLite + MongoDB
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest --input events.jsonl

# 3. Generate an admin JWT token
TOKEN=$(java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin 2>/dev/null)

# 4. Start the API server (runs on port 7070)
java -jar target/endpoint-security-pipeline-1.0.0.jar serve &

# 5. Query endpoint summary
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/summary/ep-17ed0289 | jq

# 6. Query security alerts (admin only)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/alerts | jq

# 7. Query with filters and pagination
curl -s -H "Authorization: Bearer $TOKEN" "http://localhost:7070/api/v1/alerts?min_score=80&limit=5" | jq
```

Replace `ep-17ed0289` with an actual endpoint ID from your generated data. To find valid IDs, check the JSONL output or query alerts first — the `endpoint_id` field in any alert response can be used for the summary endpoint.

## Part 1: Data Collection Simulation

Continuously generates mock security events, normalizes them, and writes to a JSONL file.

- Generates events with: `timestamp` (ISO 8601), `endpoint_id`, `event_type`, `user_id`, `process_name`
- ~3% of events (configurable) are security alerts with `alert_score` (1-100) and `alert_reason`
- Filters out denylist processes (`system_idle_process`, `svchost.exe`)
- Derives `is_alert` boolean from presence of `alert_score`

```bash
# Run with defaults (events.jsonl, 3% alert rate)
java -jar target/endpoint-security-pipeline-1.0.0.jar generate

# Custom output path and alert rate
java -jar target/endpoint-security-pipeline-1.0.0.jar generate -o /tmp/events.jsonl -a 10

# Help
java -jar target/endpoint-security-pipeline-1.0.0.jar generate --help
```

Press `Ctrl+C` to stop. The generator flushes buffered events and shuts down cleanly.

## Part 2: Data Storage and Persistence

Reads the JSONL file, routes non-alert events to SQLite and alert events to MongoDB.

```bash
# Run with defaults (ensure MongoDB is running — see Setup & Build)
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest --input events.jsonl

# Custom database paths
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest -i events.jsonl -d custom.db -m mongodb://localhost:27017

# Help
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest --help
```

### Schema

**SQLite (non-alert events):**

```sql
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    user_id TEXT NOT NULL,
    process_name TEXT NOT NULL
);

-- SQLite uses B-tree indexes by default (the only index type it supports).
CREATE INDEX idx_events_endpoint_id ON events(endpoint_id);
CREATE INDEX idx_events_timestamp ON events(timestamp);
```

**MongoDB (alert events only):**

Collection: `alerts`

```json
{
    "timestamp": "2026-01-30T14:23:01.000Z",
    "endpoint_id": "ep-a1b2c3d4",
    "event_type": "process_start",
    "user_id": "user-042",
    "process_name": "powershell.exe",
    "alert_score": 78,
    "alert_reason": "Suspicious PowerShell execution with encoded command"
}
```

Indexes (compound, following the [ESR rule](https://www.mongodb.com/docs/manual/tutorial/equality-sort-range-rule/) — Equality → Sort → Range). All indexes include `_id` in the sort key to support deterministic cursor-based pagination when timestamps collide:
- `{ timestamp: -1, _id: -1 }` — no-filter queries sorted by recency
- `{ alert_score: 1, timestamp: -1, _id: -1 }` — min_score range + timestamp sort
- `{ endpoint_id: 1, timestamp: -1, _id: -1, alert_score: 1 }` — endpoint equality + timestamp sort + optional score range

No `is_alert` field stored in MongoDB — presence in the `alerts` collection implies it.

## Advanced Mode: High-Throughput Parallel Pipeline

The default pipeline is single-threaded and preserves strict timestamp ordering — events are generated, written, and ingested in sequence. Advanced mode trades ordering for throughput by parallelizing both generation and ingestion.

**The ordering trade-off is safe** because the database handles ordering at query time. SQLite's B-tree index on `endpoint_id` and MongoDB's compound indexes (sorted by `timestamp DESC`) ensure that queries always return results in the correct order regardless of insertion order. The indexes are B-tree structures that maintain sorted order on disk — so even if events arrive out of sequence, any `ORDER BY timestamp` query traverses the index in sorted order without a post-sort step.

### How It Works

**Generation** — instead of one thread writing to a single file, N platform threads (one per CPU core) each write to their own shard file. Platform threads are used here because event generation is CPU-bound (random number generation, string building, JSON serialization) — virtual threads provide no benefit when there is no blocking I/O for the scheduler to exploit. Each shard auto-rotates to a new segment file after 1,000 events. A background compactor thread merges completed segments into compacted files, reducing the file count for the ingestor.

```
EventGenerator --advanced
├── PlatformThread-0 → generate → normalize → shard-0-0001.jsonl, shard-0-0002.jsonl, ...
├── PlatformThread-1 → generate → normalize → shard-1-0001.jsonl, shard-1-0002.jsonl, ...
├── ...
└── CompactorThread → merges completed segments → compacted-0001.jsonl, compacted-0002.jsonl, ...
```

**Ingestion** — discovers all `.jsonl` files in the output directory and reads each in its own virtual thread. File I/O and JSON parsing (the expensive work) run concurrently. Both databases use the same thread-local writer pattern:

- **MongoDB** — each virtual thread gets its own `AlertRepository` via `newThreadLocalWriter()`, which shares the parent's `MongoCollection` (thread-safe) but has its own batch buffer. Zero lock contention — each thread's `insertMany` executes independently through the driver's connection pool.
- **SQLite** — each virtual thread gets its own `EventRepository` via `newThreadLocalWriter()`, which shares the parent's `HikariDataSource` (thread-safe) but has its own batch buffer. Zero Java-level lock contention — no `ReentrantLock` or `synchronized`. SQLite serializes writes at the file-lock level, but the Java code is lock-free. With a multi-writer database like PostgreSQL, the same code delivers true parallel writes with no changes.

Connection pool sizes are set to `Runtime.availableProcessors()` — the number of CPU cores bounds the useful database concurrency, not the number of virtual threads. The pool acts as a natural throttle: when a virtual thread calls `flush()` and all connections are busy, it **parks cheaply** (unmounts from its carrier OS thread) until a connection is returned. The carrier is free to run other virtual threads doing file I/O and JSON parsing in the meantime. This decouples the I/O-bound read layer (unbounded virtual threads, one per file) from the database-bound write layer (bounded by cores). Matching pool size to thread count would flood the database with more concurrent operations than it can efficiently handle.

> **Virtual thread pinning:** This implementation assumes the underlying connection pools (HikariCP for SQLite, MongoDB Java driver) do not use `synchronized` blocks on hot paths, so virtual threads will not pin their carrier (OS) threads while waiting for connections. Both libraries use `java.util.concurrent` locks internally, which is safe. On **Java 23+** ([JEP 491](https://openjdk.org/jeps/491)) pinning on `synchronized` is fixed entirely, making this assumption irrelevant.

```
DataIngestor --advanced
├── VirtualThread-0 → read file → parse JSON → thread-local EventRepo (SQLite) + AlertRepo (MongoDB)
├── VirtualThread-1 → read file → parse JSON → thread-local EventRepo (SQLite) + AlertRepo (MongoDB)
└── ...
```

### Usage

```bash
# --- Generation ---

# Default mode: single-threaded, ordered, single output file
java -jar target/endpoint-security-pipeline-1.0.0.jar generate -o events.jsonl

# Advanced mode: parallel platform threads, sharded output directory
java -jar target/endpoint-security-pipeline-1.0.0.jar generate --advanced -o output-dir/

# With custom compaction threshold (default: 5 segments before compaction)
java -jar target/endpoint-security-pipeline-1.0.0.jar generate --advanced --compact-threshold 8 -o output-dir/

# --- Ingestion ---

# Default mode: serial, single file
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest --input events.jsonl

# Advanced mode: parallel, reads all .jsonl files in directory
java -jar target/endpoint-security-pipeline-1.0.0.jar ingest --advanced --input output-dir/
```

### Architecture: Strategy Pattern

Both the generator and ingestor use the strategy pattern to select the execution model at runtime. The `--advanced` flag is the only branching point — everything downstream (shutdown hooks, repo wiring, run calls) is unified.

| Component | Strategy Interface | Default | Advanced |
|---|---|---|---|
| Generator | `GenerationMode` | `DefaultGenerationMode` — single thread, caller-controlled flush | `ParallelGenerationMode` — N platform threads (one per core), per-shard writers |
| Writer | `EventWriter` | `JsonlEventWriter` — single file | `ShardedEventWriter` — N shards, segment rotation, background compaction |
| Ingestor | `IngestionMode` | `DefaultIngestionMode` — serial file read | `ParallelIngestionMode` — virtual thread per file, thread-local writers for both SQLite and MongoDB |

### Benchmark: Default vs Advanced Generation

Measured on an 8-core machine generating ~50,000 events (`GeneratorBenchmarkTest`):

| Mode | Threads | Time | Events Written | Throughput |
|---|---|---|---|---|
| Default (single-threaded) | 1 | 368 ms | ~40,000 | ~109,000 events/sec |
| Advanced (parallel sharded) | 8 | 200 ms | ~40,000 | ~200,000 events/sec |

**Speedup: ~1.8x** — the parallel mode nearly doubles throughput by distributing generation and writes across 8 shards. The speedup is sub-linear because the workload is not purely CPU-bound: file I/O, JSON serialization, and the shared `EventProcessor.normalize()` call introduce contention. On a system with faster storage (NVMe, tmpfs) the gap widens further.

> Event counts are approximate because the `EventProcessor` denylist filters ~20% of generated events, and the parallel mode's threads may slightly overshoot the target before stopping.

### Benchmark: Default vs Advanced Ingestion

Measured on the same 8-core machine ingesting 50,000 events into SQLite + MongoDB (`IngestionBenchmarkTest`):

**Mixed workload (~3% alerts → MongoDB, ~97% events → SQLite):**

| Mode | Threads | Time | SQLite Rows | MongoDB Alerts | Throughput |
|---|---|---|---|---|---|
| Default (serial) | 1 | 468 ms | 48,483 | 1,517 | ~107,000 events/sec |
| Advanced (parallel) | 8 virtual | 383 ms | 48,483 | 1,517 | ~131,000 events/sec |

**Speedup: ~1.2x** — modest improvement. SQLite serializes writes at the file-lock level (a `busy_timeout` of 30 seconds prevents `SQLITE_BUSY` errors, but threads still wait in line). The parallelism benefit comes mainly from concurrent file I/O and JSON parsing overlapping with SQLite waits.

**MongoDB-only workload (100% alerts):**

| Mode | Threads | Time | MongoDB Alerts | Throughput |
|---|---|---|---|---|
| Default (serial) | 1 | 743 ms | 50,000 | ~67,000 events/sec |
| Advanced (parallel) | 8 virtual | 279 ms | 50,000 | ~179,000 events/sec |

**Speedup: ~2.7x** — when the bottleneck shifts from SQLite's single-writer lock to MongoDB (which supports concurrent writers natively), the parallel mode delivers a significant speedup. Each virtual thread's `insertMany` executes independently through the driver's connection pool. The same architecture with PostgreSQL replacing SQLite would show similar gains for the event writes.

## Part 3: Data Analysis & API

REST API for querying event summaries and security alerts.

```bash
# Start the API server (default port 7070)
java -jar target/endpoint-security-pipeline-1.0.0.jar serve

# Custom port and database paths
java -jar target/endpoint-security-pipeline-1.0.0.jar serve --port 8080 -d custom.db --mongo-uri mongodb://localhost:27017

# Help
java -jar target/endpoint-security-pipeline-1.0.0.jar serve --help
```

### Endpoints

**GET /api/v1/summary/{endpoint_id}** — Endpoint event summary (analyst, admin)

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/summary/ep-17ed0289
```

Response:
```json
{
  "endpoint_id": "ep-17ed0289",
  "total_events": 8,
  "most_frequent_process": "powershell.exe",
  "event_type_breakdown": {
    "network_connection": 4,
    "process_start": 2,
    "file_access": 2
  }
}
```

**GET /api/v1/alerts** — Query security alerts with pagination (admin only)

| Parameter     | Description                          | Required | Default |
|---------------|--------------------------------------|----------|---------|
| `endpoint_id` | Filter by endpoint                   | No       | all     |
| `min_score`   | Minimum alert score (0-100)          | No       | none    |
| `limit`       | Maximum results per page             | No       | 10      |
| `cursor`      | Opaque cursor from previous response | No       | (first page) |

```bash
# First page of alerts (default: 10 most recent)
curl -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/alerts

# Next page — pass the cursor from the previous response
curl -H "Authorization: Bearer $TOKEN" "http://localhost:7070/api/v1/alerts?cursor=eyJ0cyI6IjIwMjYtMDEtMzBUMTQ6MDI6MDBaIiwiaWQiOiI2NzlhMTIzNCJ9"

# Filter by endpoint with pagination
curl -H "Authorization: Bearer $TOKEN" "http://localhost:7070/api/v1/alerts?endpoint_id=ep-cb7d4e62&limit=5"

# Filter by minimum score
curl -H "Authorization: Bearer $TOKEN" "http://localhost:7070/api/v1/alerts?min_score=80"

# Combined filters + cursor pagination
curl -H "Authorization: Bearer $TOKEN" "http://localhost:7070/api/v1/alerts?endpoint_id=ep-cb7d4e62&min_score=50&limit=20"
```

Response:
```json
{
  "data": [
    {
      "timestamp": "2026-01-30T14:02:00Z",
      "endpoint_id": "ep-cb7d4e62",
      "event_type": "process_start",
      "user_id": "user-042",
      "process_name": "powershell.exe",
      "alert_score": 78,
      "alert_reason": "Suspicious PowerShell execution with encoded command"
    }
  ],
  "limit": 10,
  "next_cursor": null,
  "count": 1
}
```

When `next_cursor` is `null`, there are no more pages. Otherwise, pass the cursor value as `?cursor=<value>` to fetch the next page.

### Cursor-based Pagination

Pagination uses **cursor-based (keyset/seek)** pagination modelled after Elasticsearch's `search_after`. Results are sorted by `(timestamp DESC, _id DESC)` — the compound sort guarantees deterministic ordering even when multiple alerts share the same timestamp.

Each response includes a `next_cursor` field — an opaque Base64-encoded token that encodes the last document's position. Clients pass it back as `?cursor=<token>` to fetch the next page. When `next_cursor` is `null`, there are no more pages.

**Why cursor-based over offset-based?**

| Aspect | Offset (`skip`/`limit`) | Cursor (seek) |
|--------|------------------------|---------------|
| Page fetch cost | O(n) at depth — MongoDB scans and discards skipped documents | O(1) — index-backed seek to resume position |
| Deep pagination | Degrades with depth; unusable at 100K+ offset | Constant performance regardless of depth |
| Random page access | Supported (`?offset=5000`) | Not supported — forward-only |
| Data consistency | Vulnerable to phantom reads — inserts/deletes between pages cause duplicates or gaps | Stable — cursor marks an exact position in the sorted index |

For a security alert pipeline where alerts are append-only and analysts page through recent alerts sequentially, cursor-based is the right fit. The trade-off (no random page jumps) is acceptable because security alert triage is inherently sequential.

**Cursor format (Elasticsearch-style):**

- **Compound cursor** — when the page contains duplicate timestamps, both `timestamp` and `_id` are needed as a tiebreaker: `Base64({"ts":"...","id":"..."})`
- **ID-only cursor** — when timestamps on the page are unique, only `_id` is stored (shorter token): `Base64({"id":"..."})`

On decode, an id-only cursor triggers a single indexed `_id` lookup to recover the timestamp before constructing the seek condition: `timestamp < cursor_ts OR (timestamp == cursor_ts AND _id < cursor_id)`.

**Index support:** All MongoDB indexes include `_id` in the sort key to support cursor-based seeks:
- `{ timestamp: -1, _id: -1 }` — unfiltered queries
- `{ alert_score: 1, timestamp: -1, _id: -1 }` — score filter + sort
- `{ endpoint_id: 1, timestamp: -1, _id: -1, alert_score: 1 }` — combined filters + sort

## Part 4: API Security

JWT-based authentication with role-based access control. Two modes: **Bearer** (default) and **DPoP** (proof-of-possession).

### Key Storage

The server's RSA key pair is stored in a PKCS12 keystore bundled in the JAR at `src/main/resources/keystore.p12`. The default password is `changeit`.

> **Note:** The default keystore password is intentionally simple for assessment convenience. Production deployments would use a strong password injected via environment variable or secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault). The keystore itself would not be bundled in the JAR — it would be mounted at runtime.

To regenerate the server keystore (optional — a pre-generated one is included):

```bash
keytool -genkeypair -alias server -keyalg RSA -keysize 2048 \
  -storetype PKCS12 -keystore src/main/resources/keystore.p12 \
  -storepass changeit -dname "CN=endpoint-security-pipeline" -validity 3650
```

### Token Generation

```bash
# Admin token (uses bundled keystore automatically)
java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin

# Analyst token
java -jar target/endpoint-security-pipeline-1.0.0.jar token --role analyst

# DPoP-bound admin token (generates client keystore at dpop-client.p12)
java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin --dpop

# Custom keystore
java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin --keystore /path/to/custom.p12 --password mypass
```

Tokens are printed to stdout (pipeable); metadata goes to stderr.

### Pre-generated Test Tokens

For convenience, here are pre-generated Bearer tokens signed with the bundled keystore. These expire 1 week from generation — regenerate with the commands above if expired. These tokens are for **Bearer mode only** — DPoP mode requires tokens with a `cnf.jkt` claim bound to a client key pair (see [DPoP Mode](#dpop-mode) below).

**Admin token** (access to all endpoints):

```
eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbi11c2VyIiwiYXVkIjoiZW5kcG9pbnQtc2VjdXJpdHktYXBpIiwibmJmIjoxNzY5ODg5OTA5LCJyb2xlIjoiYWRtaW4iLCJpc3MiOiJlbmRwb2ludC1zZWN1cml0eS1waXBlbGluZSIsImV4cCI6MTc3MDQ5NDcwOSwiaWF0IjoxNzY5ODg5OTA5LCJqdGkiOiIyMDI5NmYxZS1iOTg3LTRiZGMtOWM0My0xMTFmMTQyNzJjMzkiLCJjbGllbnRfaWQiOiJwaXBlbGluZS1jbGktY2xpZW50In0.MQ05AxYVU3_AndBX5Qa2QLaF5tZyyDtxkvCn97l0I5egtlY9myrFyvQNndP8yJNPLm-IOv3-nFM3z7ViOKAyMGJnVUvgYSlYwBUPhUDvjPaC4KcNgNPY-TXyDuAa59T24pAdHP5E3RSh0154oPlkDCfhqR6czvgEwoXhv-REG26f8cJUtWvePjkVzEFGqAlSXfPMSC02wsklB8OzotHEUM0xsiAyijN7PpvLHzGDMIUlpD6kf_FTeckHs-cNd09yBrp6lAHyAt6_47O3k14RnpgMsl3WkaSw1laR0psRZXmKg671XYbYvDv69xUJ6JmHXvCcQNCm07Aoxfcso-1BAg
```

**Analyst token** (summary only, no alerts access):

```
eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbmFseXN0LXVzZXIiLCJhdWQiOiJlbmRwb2ludC1zZWN1cml0eS1hcGkiLCJuYmYiOjE3Njk4ODk5MTMsInJvbGUiOiJhbmFseXN0IiwiaXNzIjoiZW5kcG9pbnQtc2VjdXJpdHktcGlwZWxpbmUiLCJleHAiOjE3NzA0OTQ3MTMsImlhdCI6MTc2OTg4OTkxMywianRpIjoiZjMzZWQxMWEtZDhiYS00NWQyLThhZjYtNDIzNzJiYWYyMWYxIiwiY2xpZW50X2lkIjoicGlwZWxpbmUtY2xpLWNsaWVudCJ9.0vJxH3-MWmLPLONjHw2h9ctjZllQQyO_ABaGJBtJgtKp0dRqo_BMmXGXCKSsXykIdoPaCZPahrE1smgAMc_r70GvvPth4XQIi3gieo-uosy53sRQgaSXg9q0Ct7MGzKNKeNFAXJYnnbTvVEnXoAO4i6rWCKyFn5wM3Efi58k0MXrqZ3pETVJUN3A3fIbk6E1o5w4jVzfRAwMjC_2PX0ZEyMWC7PyqUqfSD5FXtbOlLYhT51ER3ZgcG8MUoRd3NJrwzZAZ7y3XaZSkW7No9K54jj3CsQj871qYznSNYZCCUaKpowXiCiohkVXQZtETeT-Lp-SwM5IyG_9KHCSKFVckg
```

Quick test with the pre-generated tokens:

```bash
# Admin — can access both endpoints
curl -H "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbi11c2VyIiwiYXVkIjoiZW5kcG9pbnQtc2VjdXJpdHktYXBpIiwibmJmIjoxNzY5ODg5OTA5LCJyb2xlIjoiYWRtaW4iLCJpc3MiOiJlbmRwb2ludC1zZWN1cml0eS1waXBlbGluZSIsImV4cCI6MTc3MDQ5NDcwOSwiaWF0IjoxNzY5ODg5OTA5LCJqdGkiOiIyMDI5NmYxZS1iOTg3LTRiZGMtOWM0My0xMTFmMTQyNzJjMzkiLCJjbGllbnRfaWQiOiJwaXBlbGluZS1jbGktY2xpZW50In0.MQ05AxYVU3_AndBX5Qa2QLaF5tZyyDtxkvCn97l0I5egtlY9myrFyvQNndP8yJNPLm-IOv3-nFM3z7ViOKAyMGJnVUvgYSlYwBUPhUDvjPaC4KcNgNPY-TXyDuAa59T24pAdHP5E3RSh0154oPlkDCfhqR6czvgEwoXhv-REG26f8cJUtWvePjkVzEFGqAlSXfPMSC02wsklB8OzotHEUM0xsiAyijN7PpvLHzGDMIUlpD6kf_FTeckHs-cNd09yBrp6lAHyAt6_47O3k14RnpgMsl3WkaSw1laR0psRZXmKg671XYbYvDv69xUJ6JmHXvCcQNCm07Aoxfcso-1BAg" http://localhost:7070/api/v1/alerts

# Analyst — gets 403 on alerts
curl -H "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbmFseXN0LXVzZXIiLCJhdWQiOiJlbmRwb2ludC1zZWN1cml0eS1hcGkiLCJuYmYiOjE3Njk4ODk5MTMsInJvbGUiOiJhbmFseXN0IiwiaXNzIjoiZW5kcG9pbnQtc2VjdXJpdHktcGlwZWxpbmUiLCJleHAiOjE3NzA0OTQ3MTMsImlhdCI6MTc2OTg4OTkxMywianRpIjoiZjMzZWQxMWEtZDhiYS00NWQyLThhZjYtNDIzNzJiYWYyMWYxIiwiY2xpZW50X2lkIjoicGlwZWxpbmUtY2xpLWNsaWVudCJ9.0vJxH3-MWmLPLONjHw2h9ctjZllQQyO_ABaGJBtJgtKp0dRqo_BMmXGXCKSsXykIdoPaCZPahrE1smgAMc_r70GvvPth4XQIi3gieo-uosy53sRQgaSXg9q0Ct7MGzKNKeNFAXJYnnbTvVEnXoAO4i6rWCKyFn5wM3Efi58k0MXrqZ3pETVJUN3A3fIbk6E1o5w4jVzfRAwMjC_2PX0ZEyMWC7PyqUqfSD5FXtbOlLYhT51ER3ZgcG8MUoRd3NJrwzZAZ7y3XaZSkW7No9K54jj3CsQj871qYznSNYZCCUaKpowXiCiohkVXQZtETeT-Lp-SwM5IyG_9KHCSKFVckg" http://localhost:7070/api/v1/alerts
```

### Bearer Mode (default)

```bash
# Start server
java -jar target/endpoint-security-pipeline-1.0.0.jar serve

# Generate a token and save it
TOKEN=$(java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin 2>/dev/null)

# Query with Bearer token
curl -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/summary/ep-17ed0289
curl -H "Authorization: Bearer $TOKEN" http://localhost:7070/api/v1/alerts
```

### DPoP Mode

DPoP tokens cannot be pre-generated because they are cryptographically bound to a client key pair (`cnf.jkt` claim). You must generate both the token and a per-request proof at test time.

**Step 1: Start the server with DPoP enforcement**

```bash
java -jar target/endpoint-security-pipeline-1.0.0.jar serve --dpop
```

**Step 2: Generate a DPoP-bound admin token** (creates `dpop-client.p12` keystore)

```bash
TOKEN=$(java -jar target/endpoint-security-pipeline-1.0.0.jar token --role admin --dpop 2>/dev/null)
```

**Step 3: Generate a proof and query the alerts endpoint**

Each proof is single-use — bound to a specific HTTP method, URL, and access token, valid for ~30 seconds. Generate a new proof for each request.

```bash
# Generate proof for GET /api/v1/alerts
PROOF=$(java -jar target/endpoint-security-pipeline-1.0.0.jar dpop-proof --url http://localhost:7070/api/v1/alerts --token "$TOKEN" 2>/dev/null)

# Query with DPoP token + proof
curl -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" http://localhost:7070/api/v1/alerts
```

**Step 4: Generate a proof for a different endpoint**

```bash
# Generate proof for GET /api/v1/summary (different URL = different proof)
PROOF=$(java -jar target/endpoint-security-pipeline-1.0.0.jar dpop-proof --url http://localhost:7070/api/v1/summary/ep-17ed0289 --token "$TOKEN" 2>/dev/null)

curl -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" http://localhost:7070/api/v1/summary/ep-17ed0289
```

**Step 5: Demonstrate DPoP replay protection**

```bash
# Reusing the same proof from Step 4 on a different endpoint fails (URL mismatch)
curl -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" http://localhost:7070/api/v1/alerts
# → 401: "DPoP proof does not match request URL"
```

The DPoP client keystore (`dpop-client.p12`) is password-protected with the same default password (`changeit`).

### Authorization Matrix

| Endpoint                              | `analyst` | `admin` |
|---------------------------------------|-----------|---------|
| `GET /api/v1/summary/{endpoint_id}`   | Yes       | Yes     |
| `GET /api/v1/alerts`                  | No (403)  | Yes     |

### Auth Error Responses

| Status | Meaning                                      |
|--------|----------------------------------------------|
| 401    | Missing/malformed header, invalid signature, expired token, wrong audience, missing role |
| 403    | Valid token but insufficient role for the endpoint |

### Token Claims

All registered claims per [RFC 7519 §4.1](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1):

```json
{
  "iss": "endpoint-security-pipeline",
  "sub": "admin-user",
  "aud": "endpoint-security-api",
  "exp": 1707204800,
  "nbf": 1706600000,
  "iat": 1706600000,
  "jti": "550e8400-e29b-41d4-a716-446655440000",
  "role": "admin",
  "client_id": "pipeline-cli-client",
  "cnf": { "jkt": "<JWK thumbprint>" }
}
```

| Claim | RFC Reference | Purpose |
|-------|--------------|---------|
| `iss` | §4.1.1 | Issuer — must be `endpoint-security-pipeline` |
| `sub` | §4.1.2 | Subject — identifies the token holder |
| `aud` | §4.1.3 | Audience — must be `endpoint-security-api` |
| `exp` | §4.1.4 | Expiration — token rejected after this time |
| `nbf` | §4.1.5 | Not Before — token rejected before this time |
| `iat` | §4.1.6 | Issued At — when the token was created |
| `jti` | §4.1.7 | JWT ID — unique identifier, prevents replay |
| `client_id` | Custom | Identifies the registered client application, prevents cross-client token replay |
| `role` | Custom | Authorization role (`admin` or `analyst`) |
| `cnf` | RFC 7800 | DPoP key binding (only on DPoP-bound tokens) |

Token expiry is set to 1 week for assessment convenience — production would use short-lived tokens (minutes) with refresh token rotation.

## Running Tests

```bash
mvn test
```

139 tests covering:
- EventProcessor: timestamp validation, denylist filtering, `isAlert` derivation, field passthrough
- JsonlEventWriter: JSONL format, JSON field names, alert field inclusion/omission, append mode
- ShardedEventWriter: multi-shard writes, segment rotation, background compaction, final compaction on close, parallel write event preservation, round-robin fallback
- EventGenerator: required fields, denylist exclusion, alert percentage control, graceful shutdown
- ParallelGenerationMode: multi-shard platform thread orchestration, graceful stop, event preservation across segment rotation, denylist filtering in parallel mode
- SqliteEventRepository: schema, indexes, batch inserts, idempotent re-run, field preservation, grouped event queries
- MongoAlertRepository: schema, compound indexes, alert storage, batch flush, findAlerts with endpoint/score filters, cursor-based pagination (requires Docker MongoDB)
- DataIngestor: routing by `is_alert`, empty file handling, malformed line handling, parallel ingestion from directory, empty directory handling
- EventQueryService: summary queries, event counts, most frequent process, breakdown ordering, endpoint isolation, input validation
- AlertQueryService: filter by endpoint/score/both, default limit, sort order, field preservation, cursor-based pagination, input validation (min_score, negative limit)
- CursorCodec: compound cursor encoding/decoding, id-only cursor encoding/decoding, URL-safe Base64 format, round-trip fidelity, error handling (garbage input, invalid JSON, missing fields)
- CursorPagination: exact page boundaries (total=pageSize, total=N×pageSize), empty collection, single item, fewer-than-page results, full traversal (no duplicates, no gaps, sort order preserved), duplicate timestamps with _id tiebreaker, mixed unique/duplicate timestamps, cursor + endpoint_id filter, cursor + min_score filter, cursor + both filters, page size of 1, large limit single page
- ApiServer (Bearer): HTTP integration tests for summary (200/404) and alerts (200/400) endpoints, cursor pagination (limit/cursor query params, next_cursor in response), content type, error responses, invalid cursor (400), JWT authentication (missing/malformed/expired/wrong-key/wrong-audience/wrong-issuer/wrong-client_id/missing-role/not-yet-valid → 401), role-based authorization (analyst vs admin → 200/403)
- ApiServer (DPoP): end-to-end DPoP proof-of-possession tests — valid request (200), missing proof (401), wrong URL (401), wrong client key (401), Bearer on DPoP server (401), admin alerts access with DPoP (200)
- GeneratorBenchmark: default vs advanced generation throughput comparison (50,000 events)
- IngestionBenchmark: default vs parallel ingestion throughput — mixed workload (3% MongoDB, 97% SQLite) and MongoDB-only workload (100% alerts), requires MongoDB

---

## Design Notes

### Part 1: Data Collection

- **Java Records** for the `SecurityEvent` model — immutable data carrier, no boilerplate.
- **EventProcessor** as a separate class with `Optional<SecurityEvent> normalize(event)` — single responsibility, independently testable. Validation and filtering belong in the processor, not the data carrier.
- **EventWriter interface** with `JsonlEventWriter` implementation — allows swapping output format (e.g., CSV) without changing the generator. The assessment hints at this with "e.g., a line-delimited JSON file or CSV."
- **Constructor injection** — `EventGenerator` takes its dependencies (`EventProcessor`, `EventWriter`) via constructor for testability.
- **ThreadLocalRandom** instead of `UUID.randomUUID()` — avoids `SecureRandom` overhead for mock data generation.
- **Graceful shutdown** — each `GenerationMode` owns its own `AtomicBoolean running` flag and exposes a `stop()` method. The `EventGenerator.stop()` delegates to `mode.stop()` and then awaits a `CountDownLatch` to ensure the generation loop completes before the shutdown hook closes the writer. Final flush in a `finally` block ensures no data loss even on exceptions.
- **Strategy pattern for execution model** — `GenerationMode` interface with `DefaultGenerationMode` (single-threaded, ordered) and `ParallelGenerationMode` (platform threads, throughput-optimized). The generator delegates to the injected mode via `mode.execute(eventSupplier)` — no branching on mode type. Each mode owns its lifecycle (threading, flush, stop). Same pattern on the ingestor side with `IngestionMode`.
- **Platform threads for generation, virtual threads for ingestion** — event generation is CPU-bound (random numbers, string building, JSON serialization), so a fixed platform thread pool sized to `availableProcessors()` communicates intent clearly and avoids the misleading suggestion of I/O-bound work. Ingestion is I/O-bound (file reads, database pool checkout), so virtual threads multiplex efficiently onto carriers while parked on I/O.

### Part 2: Data Storage

- **SQLite over PostgreSQL** — zero infrastructure for the reviewer. SQLite is sufficient for the relational store requirements and avoids needing Docker for both databases.
- **Typed schema over JSONB** — our event structure is well-defined and stable. A proper relational schema with typed columns gives us query performance and constraint enforcement directly on columns, without JSON path extraction. JSONB would be appropriate if the schema were semi-structured or evolving frequently, but here it would sidestep the schema design the assessment asks for.
- **Clean separation** — non-alert events in SQLite, alert events in MongoDB. No duplication across stores.
- **Batch inserts** for both stores to minimize IO overhead during ingestion.
- **No sharding/partitioning** — appropriate for the assessment's data volume. In production:
  - **Relational store:** SQLite doesn't support partitioning. For higher write throughput and horizontal scaling, we'd move to PostgreSQL with table partitioning (e.g., range partitioning on `timestamp`) or a distributed RDBMS like CockroachDB/Citus.
  - **MongoDB:** For high alert volume, we'd shard on `endpoint_id` as the shard key since it's the primary query key and distributes evenly across shards. This requires a replica set and config server, which is unnecessary for a single-node local setup.

### Part 3: API Development

- **Javalin over Spring Boot** — lightweight embedded HTTP server with minimal dependencies. Spring Boot would bring ~30+ transitive JARs for two REST endpoints. Javalin maps directly to our scope: path-param routing, JSON serialization, and exception handlers.
- **Service classes** (`EventQueryService`, `AlertQueryService`) separate query logic from HTTP routing — independently testable and reusable if we add new endpoints or a CLI query mode.
- **Record DTOs** (`SummaryResponse`, `AlertResponse`) for API contracts — compile-time JSON shape guarantees via `@JsonProperty`, immutable, no boilerplate.
- **Constructor injection** — `ApiServer` receives its service dependencies for testability (no static singletons or service locators).
- **WAL mode** on SQLite — enables concurrent reads from the API while the ingestion pipeline may be writing. Without WAL, any write would lock out all readers.
- **Dynamic MongoDB filters** — `Filters.and()` with an accumulator list allows composable query construction without branching on every filter combination.
- **Cursor-based pagination** (keyset/seek) on all alert queries — prevents unbounded result sets with O(1) page fetches regardless of depth. Modelled after Elasticsearch's `search_after`: the response includes an opaque `next_cursor` token (Base64-encoded `timestamp` + `_id` or just `_id` when timestamps are unique). Clients pass `?cursor=<token>` for the next page. When `next_cursor` is `null`, there are no more pages.

### Part 4: API Security

- **RS256 over HS256** — asymmetric signing separates concerns: only the token issuer holds the private key, while the API server only needs the public key to verify. With HMAC, every service that verifies tokens also has the power to forge them.
- **Audience (`aud`) validation** — the access token must target `endpoint-security-api`. Prevents token reuse across services in a multi-service architecture. Checked before role extraction so a valid-but-wrong-audience token is rejected as unauthorized.
- **Javalin `RouteRole` + `beforeMatched`** — declarative per-route authorization without custom annotations. Routes declare their allowed roles inline (`.get("/path", handler, Role.ANALYST, Role.ADMIN)`), and a single `beforeMatched` handler combines authentication + authorization. No role-checking boilerplate in handlers.
- **401 vs 403 distinction** — authentication failures (bad token, expired, wrong audience) return 401. Authorization failures (valid token, wrong role) return 403. Clients can distinguish between "re-authenticate" and "you don't have access."
- **DPoP (RFC 9449) as optional layer** — proof-of-possession binding prevents token replay by tying each request to the client's key pair. The `--dpop` flag makes it opt-in so reviewers can test basic Bearer auth first and then see the DPoP flow. Implementation validates: proof type (`dpop+jwt`), signature, HTTP method (`htm`), URL (`htu`), freshness (`iat` within 30s), JWK thumbprint against `cnf.jkt` in the access token, and access token hash (`ath`). To fully prevent replay within the 30-second freshness window, production would add a `jti` (JWT ID) cache (e.g., Redis with TTL) to ensure each proof is used exactly once — omitted here as it would require distributed infrastructure for a single-node setup.
- **PKCS12 keystore over PEM files** — password-protected keystore with integrity verification, following Java platform conventions. The server keystore is bundled in the JAR via `src/main/resources` for zero-setup reviewer experience. DPoP client keystores are generated at runtime via `keytool` (avoids internal `sun.security.x509` APIs and BouncyCastle). Default password (`changeit`) is documented as unsafe — production would use secrets injection.
- **1-week token expiry** — intentionally long for assessment convenience. Production would use short-lived access tokens (5-15 minutes) with refresh token rotation, or delegate entirely to an OAuth2 authorization server (Keycloak, Auth0) with a JWKS endpoint for key rotation.
- **No stack traces in error responses** — API exception handlers return generic error messages (e.g., `{"error": "Internal server error"}`) without stack traces. This is intentional: exposing stack traces leaks internal class names, file paths, and library versions to potential attackers. For debugging, developers should rely on the message passed to the exception — the `AuthException` and validation errors carry descriptive messages (e.g., "Invalid token issuer", "Token expired") that identify the failure reason without exposing internals. In production, server-side exception logging (with stack traces) would be added to the logger for operational visibility while keeping client responses opaque.
- **Request audit logging** — every matched request is logged via Javalin's `afterMatched` hook with the HTTP method, path, response status, authenticated user (`sub` claim), and role. Authentication and authorization failures are logged separately at WARN level via the `AuthException` handler with the failure reason. This provides a security audit trail of who accessed what, when, and whether they were denied. Example log lines:
  ```
  INFO  API GET /api/v1/summary/ep-001 → 200 | user=admin-user role=ADMIN
  WARN  AUTH GET /api/v1/alerts → 403 | reason=Forbidden: insufficient role
  ```
  In production, these audit events would be shipped to a SIEM (Splunk, Elasticsearch) for alerting and forensic analysis.

---

## Production Considerations

This project is scoped as a single-node assessment. Below are the changes we would make for a production deployment handling sustained high-volume endpoint telemetry.

### Rate Limiting

The API currently has no rate limiting — any authenticated client can issue unlimited requests. In production:

- **Per-client rate limits** using a token bucket or sliding window algorithm, keyed on the JWT `sub` or `client_id` claim. A library like [Bucket4j](https://github.com/bucket4j/bucket4j) integrates directly with Javalin's `beforeMatched` hook.
- **Tiered limits by role** — analysts querying summaries might get 100 req/s, while admin alert queries (which hit MongoDB) might be capped at 30 req/s to protect the database.
- **429 Too Many Requests** response with a `Retry-After` header so clients can back off gracefully.
- **Distributed rate limiting** — when running multiple API instances behind a load balancer, per-instance token buckets are insufficient. A shared store (Redis with `INCR`/`EXPIRE`, or a dedicated rate-limit sidecar like Envoy) ensures limits are enforced globally.

### Monitoring & Observability

The current setup relies on stdout logging. A production deployment would add:

- **Metrics (Prometheus/Micrometer)** — instrument the pipeline with counters and histograms:
  - `events_generated_total` (by shard), `events_ingested_total` (by store), `events_ingested_errors_total`
  - `api_request_duration_seconds` (by endpoint, status code), `api_requests_total`
  - `auth_failures_total` (by reason: expired, wrong audience, insufficient role)
  - `db_connection_pool_active`, `db_connection_pool_pending` (HikariCP exposes these via JMX/Micrometer)
  - `mongodb_operation_duration_seconds`, `sqlite_batch_flush_duration_seconds`
- **Distributed tracing (OpenTelemetry)** — trace a request from API entry through service layer to database query. Critical for diagnosing latency in the alert query path (MongoDB filter construction → index scan → cursor serialization).
- **Health checks** — a `/health` endpoint that verifies SQLite connectivity (simple `SELECT 1`), MongoDB connectivity (`ping`), and returns degraded status if either store is unreachable. Load balancers use this to route traffic away from unhealthy instances.
- **Structured logging (JSON)** — replace the current text-based log format with structured JSON logs (Logback + `logstash-logback-encoder`). This enables log aggregation tools (ELK, Datadog, CloudWatch) to index and query on fields like `endpoint_id`, `user`, `status`, and `duration` without regex parsing.

### Alerting

Beyond monitoring dashboards, automated alerts would fire on:

- **Ingestion lag** — if `events_ingested_total` stops increasing for >N minutes, the pipeline is stalled.
- **Error rate spikes** — if `api_requests_total{status=5xx}` exceeds a threshold (e.g., >1% of traffic), trigger an on-call page.
- **Auth anomalies** — a sudden spike in `auth_failures_total` (especially from a single `client_id` or IP) may indicate a credential stuffing or brute-force attack. Alert on rate-of-change, not absolute count.
- **Database saturation** — HikariCP pending connection count sustained above zero indicates pool exhaustion. MongoDB slow query log entries (>100ms) indicate missing indexes or query plan regression.
- **Disk space** — SQLite and JSONL shard files grow unbounded without retention policies. Alert when disk usage crosses 80%.

These alerts would be configured in Prometheus Alertmanager, PagerDuty, or Datadog Monitors, with severity-based routing (Slack for warnings, PagerDuty for critical).

### Data Partitioning & Sharding

The current setup uses a single SQLite file and a single MongoDB collection. At scale:

**SQLite → PostgreSQL with partitioning:**
- SQLite does not support table partitioning. For high write throughput, we would migrate to PostgreSQL.
- **Range partitioning on `timestamp`** (e.g., monthly partitions) keeps the active partition small and enables fast partition pruning on time-range queries. Old partitions can be detached and archived without affecting query performance on recent data.
- **Partition-level indexing** — each partition gets its own B-tree index on `endpoint_id`, keeping index size proportional to the partition rather than the full table.

**MongoDB sharding:**
- **Shard key: `endpoint_id`** — distributes alerts across shards by endpoint. Queries filtered by `endpoint_id` are routed to a single shard (targeted query), avoiding scatter-gather. The cardinality of endpoint IDs (~thousands of endpoints) provides good distribution.
- **Hashed shard key vs ranged** — hashed `endpoint_id` ensures even distribution but prevents range scans on endpoint ID (rarely needed). Ranged sharding on a compound key `{endpoint_id, timestamp}` supports both targeted lookups and time-range scans within an endpoint.
- **Chunk splitting** — MongoDB auto-splits chunks when they exceed 128 MB. For burst ingestion (e.g., a compromised endpoint generating thousands of alerts), the balancer migrates chunks across shards to prevent hotspots.
- **Config servers and mongos routers** — sharding requires a config replica set (metadata) and mongos routers (query routing), adding operational complexity. For moderate scale, a single replica set with larger hardware is simpler and sufficient.

### Database Replication & Read Replicas

**MongoDB replica set:**
- The current single-node MongoDB has no redundancy. A 3-node replica set (1 primary + 2 secondaries) provides automatic failover — if the primary goes down, the replica set elects a new primary within seconds.
- **Read replicas for API queries** — the API server can read from secondaries using `ReadPreference.secondaryPreferred()`. This offloads read traffic from the primary, which handles ingestion writes. Alert queries (especially deep pagination scans) no longer compete with `insertMany` operations for I/O.
- **Causal consistency** — with `ReadConcern.MAJORITY` and `ReadPreference.secondary()`, a client that just wrote an alert is guaranteed to see it on subsequent reads, even from a secondary. Without this, there is a replication lag window (typically <100ms) where a freshly ingested alert might not appear in API results.

**PostgreSQL (if replacing SQLite):**
- **Streaming replication** with one or more read replicas. The API server connects to the replica for `SELECT` queries; the ingestor connects to the primary for `INSERT` operations.
- **Connection routing** — a connection proxy like PgBouncer or the application's datasource configuration can route read-only transactions to replicas automatically (`target_server_type=preferSlave` in the JDBC URL or Spring's `@Transactional(readOnly = true)` routing).
- **Replication lag monitoring** — query `pg_stat_replication` on the primary and alert if `replay_lag` exceeds a threshold (e.g., >1 second). Stale reads from a lagging replica may cause an analyst to miss a recent alert.

### Data Retention & Archival

- **TTL indexes in MongoDB** — `db.alerts.createIndex({timestamp: 1}, {expireAfterSeconds: 7776000})` automatically deletes alerts older than 90 days. This prevents unbounded collection growth without manual cleanup.
- **PostgreSQL partition detach** — monthly partitions older than the retention window can be detached and moved to cold storage (S3, Glacier) for compliance, then dropped from the active table. Queries against the active table are unaffected.
- **JSONL file rotation** — the sharded writer already rotates segment files. In production, completed and compacted files would be uploaded to object storage (S3) and deleted locally. A lifecycle policy on the S3 bucket handles long-term retention tiers.

### Secrets Management

The bundled keystore with a default password (`changeit`) is suitable for assessment but not for production:

- **External secrets injection** — keystore passwords, MongoDB connection strings, and any API keys should come from environment variables or a secrets manager (AWS Secrets Manager, HashiCorp Vault, Kubernetes Secrets).
- **Key rotation** — the RS256 signing key should be rotatable without downtime. Publish the public key via a JWKS endpoint (`/.well-known/jwks.json`) so API servers fetch the current key set dynamically. During rotation, both old and new keys are active for a transition period.
- **Short-lived tokens** — reduce the token lifetime from 1 week to 5-15 minutes. Pair with refresh token rotation (RFC 6749 §6) or delegate token issuance entirely to an OAuth2 authorization server (Keycloak, Auth0) that handles token lifecycle, key rotation, and client management.

### TLS & Network Security

- **TLS termination** — the API currently runs plain HTTP. In production, terminate TLS at a reverse proxy (Nginx, Envoy) or load balancer, or configure Javalin's embedded Jetty with an SSL context.
- **Mutual TLS (mTLS)** — for service-to-service communication (e.g., ingestor → MongoDB, API → databases), mTLS ensures both parties authenticate. This is especially relevant in zero-trust network architectures.
- **Network segmentation** — databases should not be directly accessible from the internet. Place MongoDB and PostgreSQL in a private subnet, accessible only from the application tier.
