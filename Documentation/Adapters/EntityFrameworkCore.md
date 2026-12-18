# Entity Framework Core Adapter

Package: `Beskar.Audit.EntityFrameworkCore`

Works across SQLite, PostgreSQL, SQL Server, MySQL, and EF Core InMemory.

## Model Configuration

Apply all five audit entity configurations in `OnModelCreating`:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
   modelBuilder.ConfigureBeskarAudit(o =>
   {
      o.Schema = "audit";
      o.IndexProfile = AuditIndexProfile.Full; // Full | HighThroughput | Minimal
      o.EntriesTableName = "AuditLogs";
      o.ScopeHeadsTableName = "AuditScopeHeads";
      o.OutboxTableName = "AuditOutbox";
      o.CheckpointsTableName = "AuditCheckpoints";
      o.SubjectKeysTableName = "AuditSubjectKeys";
   });
}
```

| Profile | Indexes on `AuditEntryEntity` |
| --- | --- |
| `Full` (default) | Scope+Time, Scope+Sequence, Actor+Time, Target+Time, Operation+Time, EventCode+Time, Severity+Time, Time |
| `HighThroughput` | Scope+Time, Scope+Sequence |
| `Minimal` | Scope+Time only |

## Sinks: Scoped vs. Factory

- **Scoped (`AddEfCoreScopedSink<TContext>`)**: binds to the request's `TContext` (`AutoSaveChanges = false` by default). Audit rows stage alongside domain entities and commit or roll back atomically on `SaveChangesAsync`.
- **Factory (`AddEfCoreFactorySink<TContext>`)**: singleton backed by `IDbContextFactory<TContext>` (`AutoSaveChanges = true` by default). Disables `AutoDetectChangesEnabled` on write contexts, retries optimistic concurrency on `AuditScopeHeadEntity` up to `MaxConcurrencyRetries` (default `8`), and supports bulk insert.

```csharp
services.AddBeskarAudit()
   .AddEfCoreFactorySink<AppDbContext>(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
      o.UseBulkInsert = true; // ParameterizedSqlBulkInserter (900-param chunks)
      o.BulkInserter = null;  // optional custom IEfCoreAuditBulkInserter
   }, registerAsReader: true);
```

- `EnableTransactionalHashChain = true` maintains monotonic `ScopeSequence` and `Hash` across multiple pods via concurrency-token-protected `AuditScopeHeadEntity` rows.
- `UseBulkInsert = true` uses `ParameterizedSqlBulkInserter` (provider-agnostic multi-row `INSERT` respecting EF Core `RelationalTypeMapping`s, `CommandTimeout`, and <=900-parameter / <=1,000-row chunks) both standalone and alongside `EnableTransactionalHashChain` / `EnableOutbox` inside a single execution-strategy-wrapped transaction. Note that SQLite ignores `o.Schema`.

## Automatic `SaveChanges` Auditing

Implement `IAuditTrackedEntity` on domain entities and attach `BeskarAuditSaveChangesInterceptor`:

```csharp
public sealed class GuildRole : IAuditTrackedEntity
{
   public int Id { get; set; }
   public string GuildId { get; set; } = string.Empty;
   public string Name { get; set; } = string.Empty;
   [AuditRedact] public string WebhookToken { get; set; } = string.Empty;

   public string AuditScopeType => "guild";
   public string AuditScopeId => GuildId;
   public string AuditTargetId => Id.ToString(CultureInfo.InvariantCulture);
}
```

```csharp
services.AddBeskarAudit()
   .AddEfCoreSaveChangesInterceptor(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
      o.DefaultSeverity = AuditSeverity.Info;
   });

services.AddDbContextFactory<AppDbContext>((sp, opts) =>
   opts.UseSqlite(connStr).AddInterceptors(sp.GetRequiredService<BeskarAuditSaveChangesInterceptor>()));
```

Captures `Added`, `Modified` (including detached `db.Update(...)`), and `Deleted` entities, honors `[AuditIgnore]`, `[AuditRedact]`, `[AuditHash]`, `[AuditPersonalData]`, and `[AuditPropertyName]` on both public and non-public mapped properties, and enriches from `AuditAmbientContext` and registered `IAuditContextEnricher`s. Client-generated keys, updates, and deletes stage atomically in `SavingChanges` (with automatic `ChangeTracker` rollback on failed/canceled saves); database-generated `Added` keys (`IDENTITY`/`AUTOINCREMENT`) are captured in `SavedChanges` once the database assigns the primary key.

## Reader, Checkpoints & Purging (`EfCoreAuditReader<TContext>`)

Registered automatically when `registerAsReader: true`, or explicitly via `.AddEfCoreReader<TContext>(useDbContextFactory: true)`. Implements `IAuditReader`, `IAuditPurgeable`, and `IAuditCheckpointStore`:

- Keyset-paginated `QueryAsync` / `QueryPageAsync` and `CountAsync`.
- `CreateAndStoreCheckpointAsync(scope, signer)`, `VerifyChainWithLatestCheckpointAsync(scope, verifier)`, `VerifyRangeFromCheckpointAsync(startCheckpoint, verifier, endCheckpoint)`.
- `PurgeExpiredAsync(policy)` executes set-based `ExecuteDeleteAsync` on relational providers (with `RemoveRange` fallback on InMemory) while honoring `LegalHoldScopes`.

## Transactional Outbox Relay (`EfCoreAuditOutboxRelay<TContext>`)

When `EnableOutbox = true`, every committed audit row stages an `AuditOutboxEntity` in the same transaction. Drain it from a background worker to any downstream sink (SIEM, webhook, file, secondary store):

```csharp
services.AddBeskarAudit()
   .AddEfCoreOutboxRelay<AppDbContext>(downstreamSink, o =>
   {
      o.BatchSize = 100;
      o.MaxAttempts = 5;
      o.BaseRetryDelay = TimeSpan.FromSeconds(2);
      o.MaxRetryDelay = TimeSpan.FromMinutes(10);
   });

var batch = await relay.ProcessBatchAsync(ct); // (Processed, Failed, DeadLettered)
```

Also exposes `GetPendingCountAsync()`, `GetDeadLetterCountAsync()`, and `RequeueDeadLettersAsync()`. On relational providers, `ProcessBatchAsync` claims due rows using an atomic compare-and-swap lease on `NextAttemptAtUtcTicks` to avoid multi-pod duplicate delivery.

## Durable Subject Key Store (`EfCoreAuditSubjectKeyStore<TContext>`)

Persists per-subject 256-bit DEKs in `AuditSubjectKeyEntity` for [GDPR crypto-shredding](../Core/Privacy-And-Crypto-Shredding.md):

```csharp
services.AddBeskarAudit()
   .UseCryptoShredding()
   .AddEfCoreSubjectKeyStore<AppDbContext>(masterKek32);
```

- When a 32-byte `masterKek32` is provided, DEKs are wrapped at rest with AES-256-GCM (12B nonce + 16B tag + 32B ciphertext, AAD = `subjectId`). Unwrapped DEKs are cached in memory with a bounded TTL (`DefaultCacheTtl = 1 minute`, configurable via `cacheTtl`) so shredding propagates across pods automatically. Automatic KEK rotation is not built in.
- Uses lazy `IDbContextFactory<TContext>` resolution internally, so it can safely share the same `DbContext` with `BeskarAuditSaveChangesInterceptor` without DI cycles.

See [Beskar.Audit.Example.EntityFrameworkCore](../../Examples/Beskar.Audit.Example.EntityFrameworkCore/Program.cs).
