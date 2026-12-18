# Built-In Sinks & Routing

Package: `Beskar.Audit.Sinks`

## Storage Sinks

### `InMemoryAuditSink`
Thread-safe, optionally ring-bounded store implementing `IAuditSink`, `IAuditReader`, `IAuditPurgeable`, and `IAuditCheckpointStore`. Useful for tests, local tools, and bounded diagnostic buffers.

```csharp
services.AddBeskarAudit()
   .AddInMemorySink(maxRecords: 10_000, registerAsReader: true);
```

- `maxRecords: 0` (default) keeps all records; `> 0` evicts oldest entries when full.
- `Snapshot()` returns a point-in-time array copy; `Clear()` resets entries and checkpoints.

### `NullAuditSink`
No-op singleton (`NullAuditSink.Instance`) for disabling audit output without changing call sites. Register via `.AddNullSink()`.

### `FileAuditSink`
Append-only rolling NDJSON file store implementing `IAuditFlushableSink`, `IAuditReader`, `IAuditPurgeable`, `IAsyncDisposable`, and `IDisposable`.

```csharp
services.AddBeskarAudit()
   .AddFileSink(o =>
   {
      o.DirectoryPath = "/var/log/audit";
      o.FilePrefix = "audit";
      o.MaxFileSizeBytes = 32 * 1024 * 1024; // 0 = unlimited
      o.FlushImmediately = true;
   }, registerAsReader: true);
```

- Rolls to a new segment (`<prefix>-<timestamp>-<seq>.ndjson`) once the active file would exceed `MaxFileSizeBytes`.
- `QueryAsync` scans all segments and silently skips truncated or corrupt lines.
- `PurgeExpiredAsync` rewrites affected segments via atomic `.tmp` swap and respects legal holds.
- `GetLogFiles()` lists active segment paths; `DeleteFilesAsync(paths)` removes replayed or archived files.

## Routing & Fan-Out

### `CompositeAuditSink`
Dispatches every single write, batch, and `FlushAsync` call across multiple child sinks with configurable error isolation (`AuditFailurePolicy`):

| Policy | Behavior on child sink exception |
| --- | --- |
| `Throw` (default) | Propagates immediately (fail-closed). |
| `Ignore` | Invokes `onError` callback and continues to remaining sinks. |
| `Fallback` | Invokes `onError` and writes the failed record/batch to `fallbackSink`. |

### `FilteredAuditSink` & `AuditFilters`
Wraps an inner sink and forwards only matching records (batches are compacted allocation-free when all pass):

```csharp
var securityOnly = new FilteredAuditSink(
   webhookSink,
   AuditFilters.And(
      AuditFilters.MinSeverity(AuditSeverity.Warning),
      AuditFilters.Or(
         AuditFilters.Category("security"),
         AuditFilters.EventCodePrefix("auth."))));

services.AddBeskarAudit()
   .AddFilteredSink(webhookSink, AuditFilters.MinSeverity(AuditSeverity.Warning));
```

Built-in predicates on `AuditFilters`: `MinSeverity`, `Category`, `ScopeType`, `Scope`, `EventCode`, `EventCodePrefix`, `Not`, `And`, `Or`.

See [Beskar.Audit.Example.ResiliencePipeline](../../Examples/Beskar.Audit.Example.ResiliencePipeline/Program.cs).
