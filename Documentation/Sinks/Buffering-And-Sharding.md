# Buffering & Sharding

Package: `Beskar.Audit.Sinks`

Decouple hot request paths from database or network I/O by batching records asynchronously over bounded `Channel<AuditRecord>` queues.

## `BufferedAuditSink`

Single background consumer draining a bounded channel into batched `WriteBatchAsync` calls:

```csharp
services.AddBeskarAudit()
   .AddBufferedSink(innerSink, o =>
   {
      o.BoundedCapacity = 16_384;
      o.MaxBatchSize = 128;
      o.FlushInterval = TimeSpan.FromMilliseconds(250);
      o.OverflowPolicy = AuditOverflowPolicy.Wait;
      o.OnFlushError = ex => logger.LogError(ex, "Audit batch flush failed");
      o.OnBatchFlushed = count => metrics.RecordBatchFlushed(count);
      o.OnDropped = count => metrics.RecordDropped(count);
   });
```

- `FlushAsync()` wakes the background loop and waits until all records enqueued prior to the call have been dispatched (without closing the channel).
- `CompleteAndFlushAsync()` seals the channel and drains all remaining records cleanly on shutdown (`DisposeAsync()` also drains).
- `PendingCount` and `DroppedCount` expose live lock-free counters.

## `ShardedBufferedAuditSink`

Partitions writes across `N` independent channels and worker tasks by `AuditScopeKey.ComputeShardHash() % ShardCount`:

```csharp
services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.PerShard)
   .AddShardedBufferedSink(innerSink, o =>
   {
      o.ShardCount = 8; // default: Clamp(ProcessorCount, 2, 16)
      o.BoundedCapacityPerShard = 8_192;
      o.MaxBatchSize = 512;
      o.FlushInterval = TimeSpan.FromMilliseconds(100);
      o.OverflowPolicy = AuditOverflowPolicy.Wait;
      o.AssignHashChainPerShard = true;
   });
```

- **Strict per-scope ordering**: every event for a given `(ScopeType, ScopeId)` lands on the same shard worker, so order is preserved without cross-core locks.
- **Lock-free per-shard hash chaining**: when `AssignHashChainPerShard = true`, each shard computes `ScopeSequence`, `PreviousHash`, and `Hash` using the injected `IAuditHasher` with zero contention across scopes. Set `AuditRecorderOptions.HashChainMode = AuditHashChainMode.PerShard` so the recorder does not double-hash. Note that per-shard chain heads live in memory per process (for multi-pod durability across restarts, use `TransactionalStore` in EF Core or persist/restore heads externally).
- Constructor overload `ShardedBufferedAuditSink(Func<int, IAuditSink> shardSinkFactory, ...)` allows dedicated per-shard downstream sinks (e.g., separate file segments or connections).
- Exposes `ShardCount`, `DroppedCount`, `GetShardIndex(AuditScopeKey)`, `FlushAsync()`, and `CompleteAndFlushAsync()`.

## Overflow Policies (`AuditOverflowPolicy`)

| Policy | Behavior when bounded channel is full |
| --- | --- |
| `Wait` (default) | Applies async backpressure to writers until capacity frees. |
| `DropOldest` | Evicts the oldest queued record to admit the new one. |
| `DropNewest` | Evicts the newest queued record before admitting the incoming one. |
| `DropWrite` | Drops the incoming record immediately without blocking. |

See [Beskar.Audit.Example.PostgreSql](../../Examples/Beskar.Audit.Example.PostgreSql/Program.cs) and [Beskar.Audit.Example.ResiliencePipeline](../../Examples/Beskar.Audit.Example.ResiliencePipeline/Program.cs).
