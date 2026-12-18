# PostgreSQL Adapter

Package: `Beskar.Audit.PostgreSql`

Native, NativeAOT-compatible PostgreSQL ingestion and querying built directly on `NpgsqlDataSource` without EF Core overhead.

## Registration

```csharp
services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddPostgresCopySink(connectionString, o =>
   {
      o.Schema = "audit";
      o.EntriesTableName = "audit_logs";
      o.CheckpointsTableName = "audit_checkpoints";
      o.IndexProfile = PostgresAuditIndexProfile.HighThroughput; // Full | HighThroughput | Minimal
      o.UseSnakeCaseColumnNames = true;
   }, registerAsReader: true);
```

Overloads of `AddPostgresCopySink` accept a DI-registered `NpgsqlDataSource`, a connection string, or an explicit `NpgsqlDataSource`. For read-only services, use `AddPostgresReader(...)`.

## Binary `COPY` Ingestion (`PostgresCopyAuditSink`)

Streams all 22 columns per record directly through PostgreSQL `COPY ... FROM STDIN (FORMAT BINARY)` via `NpgsqlBinaryImporter`:

- Zero ORM change tracking, zero parameter-count limits per batch.
- Pair with [`ShardedBufferedAuditSink`](../Sinks/Buffering-And-Sharding.md) (`AssignHashChainPerShard = true`) to sustain tens of thousands of hash-chained events per second per node.
- `CopyCommand` exposes the precomputed SQL command for diagnostics.

## Schema DDL & Monthly Range Partitioning (`PostgresAuditSchemaSql`)

Creates standard or range-partitioned tables and indexes idempotently:

```csharp
var schema = new PostgresAuditSchemaOptions
{
   Schema = "audit",
   EntriesTableName = "audit_logs",
   CheckpointsTableName = "audit_checkpoints",
   IndexProfile = PostgresAuditIndexProfile.HighThroughput,
   UseSnakeCaseColumnNames = true
};

await PostgresAuditSchemaSql.EnsureSchemaAsync(dataSource, schema, partitioned: true);
await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(
   dataSource, DateTimeOffset.UtcNow, monthsCount: 6, schema.EntriesTableName, schema.Schema);
```

- **Partitioned layout**: `PRIMARY KEY (OccurredAtUtcTicks, Id) PARTITION BY RANGE (OccurredAtUtcTicks)` with child tables named `<EntriesTableName>_YYYY_MM`. `EnsureSchemaAsync` creates non-`public` schemas automatically (`CREATE SCHEMA IF NOT EXISTS`), and `EnsureMonthlyPartitionsAsync` computes boundaries in UTC. No `DEFAULT` partition is created, so keep upcoming months provisioned ahead of time.
- **O(1) retention drops**: drop expired months via `PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(year, month, table, schema)` with zero `VACUUM` overhead. Note that dropping an entire monthly partition bypasses row-level `LegalHoldScopes` and truncates older hash-chain history.
- **Standalone SQL builders** (for migrations): `BuildEntriesTableSql`, `BuildPartitionedParentTableSql`, `BuildCheckpointsTableSql`, `GetMonthlyPartitionName`, `BuildCreateMonthlyPartitionSql`, `BuildDropMonthlyPartitionSql`.
- **`UseSnakeCaseColumnNames = true`**: aligns every table and query with `EFCore.NamingConventions` `snake_case` columns.

## Native Reader, Checkpoints & Purging (`PostgresAuditReader`)

Implements `IAuditReader`, `IAuditPurgeable`, and `IAuditCheckpointStore` directly over parameterized `NpgsqlCommand`s:

- **Keyset pagination**: uses PostgreSQL tuple comparisons `("OccurredAtUtcTicks", "Id") > (@c_ticks, @c_id)` (or `<` for descending) for constant-time deep paging.
- **Native filtering**: `= ANY(@p_codes)` for `EventCodes` and case-insensitive `STRPOS(LOWER(...))` for `SearchText`.
- **Signed checkpoints & verification**: `CreateAndStoreCheckpointAsync(scope, signer)`, `VerifyChainWithLatestCheckpointAsync(scope, verifier)`, `VerifyRangeFromCheckpointAsync(startCheckpoint, verifier, endCheckpoint)`.
- **Row-level purging**: `PurgeExpiredAsync(policy)` deletes expired rows transactionally per category (case-insensitive `LOWER(...)`) and severity while excluding `LegalHoldScopes` with NULL-safe `IS DISTINCT FROM` predicates.

See [Beskar.Audit.Example.PostgreSql](../../Examples/Beskar.Audit.Example.PostgreSql/Program.cs) (includes a ready-to-run `docker-compose.yml` for PostgreSQL 17).
