# Shaping, Resilience & Webhooks

Package: `Beskar.Audit.Sinks`

Composable decorators stack cleanly around any storage or network `IAuditSink`:

```
Recorder -> BurstDeduplicating -> Sampling -> Buffered/Sharded -> Resilient(WAL) -> Primary Sink
```

## `SamplingAuditSink`

Drops low-severity noise while always retaining important events and keeping related trace events together:

```csharp
services.AddBeskarAudit()
   .AddSamplingSink(innerSink, o =>
   {
      o.AlwaysKeepMinSeverity = AuditSeverity.Notice;
      o.DefaultSampleRate = 0.1;
      o.SeveritySampleRates[AuditSeverity.Trace] = 0.02;
      o.EventCodeSampleRates["health.ping"] = 0.01;
      o.DeterministicKeySelector = r => r.CorrelationId ?? r.TraceId;
   });
```

- Precedence: `Severity >= AlwaysKeepMinSeverity` (always kept) -> `EventCodeSampleRates` -> `SeveritySampleRates` -> `DefaultSampleRate`.
- When `DeterministicKeySelector` returns a non-empty key, sampling hashes the key with FNV-1a + Murmur3 `fmix32` finalizer so every event in the same request or trace is kept or dropped together.
- Exposes `TotalKept` and `TotalSampledOut`.

## `BurstDeduplicatingAuditSink`

Emits the first occurrence of a repetitive low-severity event immediately, suppresses identical repeats within `Window`, and emits a single summary record once the window expires or on flush:

```csharp
services.AddBeskarAudit()
   .AddBurstDeduplicatingSink(innerSink, o =>
   {
      o.Window = TimeSpan.FromSeconds(5);
      o.BypassMinSeverity = AuditSeverity.Warning;
      o.MaxTrackedKeys = 4_096;
      o.KeySelector = null; // default: EventCode|Scope|Actor|Target|payloadDigest
   });
```

- Coalesced summaries append `[repeated N more time(s) over Xs]` to `Message` and populate `ExtraUtf8` with `coalescedCount`, `windowStartUtc`, `windowEndUtc`, and `originalExtra`.
- Call `FlushSummariesAsync(flushAll: false)` periodically to emit expired buckets, or `FlushAsync()` / `DisposeAsync()` to drain all pending summaries.
- Exposes `TotalCoalesced`.

## `ResilientAuditSink`

Wraps a primary sink with exponential backoff retries, a circuit breaker, and an optional local NDJSON Write-Ahead Log (WAL) failover directory:

```csharp
services.AddBeskarAudit()
   .AddResilientSink(primarySink, o =>
   {
      o.MaxRetries = 3;
      o.BaseRetryDelay = TimeSpan.FromMilliseconds(50);
      o.CircuitBreakerFailureThreshold = 5;
      o.CircuitBreakerOpenDuration = TimeSpan.FromSeconds(15);
      o.FallbackWalDirectory = "/var/spool/audit-wal";
      o.SinkName = "postgres";
      o.OnRetry = (name, attempt) => logger.LogWarning("Retry {Attempt} for {Sink}", attempt, name);
      o.OnFallbackSpill = ex => logger.LogError(ex, "Spilled audit batch to disk WAL");
   });
```

- Backoff delay doubles per attempt (`BaseRetryDelay * 2^attempt`, capped at `2^6`).
- After `CircuitBreakerFailureThreshold` consecutive failed operations, `IsCircuitOpen` turns `true` for `CircuitBreakerOpenDuration` and writes immediately spill to the WAL (or throw if no `FallbackWalDirectory` is set).
- Once the primary recovers, call `await resilientSink.ReplayFallbackAsync()` (resolve via `provider.GetServices<IAuditSink>().OfType<ResilientAuditSink>()` or keep the instance) to rotate/snapshot closed WAL segments, replay all spilled NDJSON records in ascending order via `WriteBatchAsync`, close the circuit, and delete only the replayed WAL files.

## `WebhookAuditSink`

Posts single records (`application/json`) or batches (`application/x-ndjson`) over HTTP with optional HMAC-SHA256 signing:

```csharp
services.AddBeskarAudit()
   .AddWebhookSink(o =>
   {
      o.Endpoint = new Uri("https://siem.example.com/ingest");
      o.HmacSecret = webhookSecret;
      o.SignatureHeaderName = "X-Beskar-Signature"; // value: sha256=<64-hex>
      o.TimestampHeaderName = "X-Beskar-Timestamp"; // value: UTC Unix seconds
      o.Headers["Authorization"] = "Bearer <token>";
   });
```

Verify incoming webhook requests on the receiver in constant time (covering both `X-Beskar-Timestamp` and raw request body to prevent replay):

```csharp
var valid = WebhookAuditSink.VerifySignature(rawBodyBytes, timestampHeader, signatureHeader, webhookSecret);
```

See [Beskar.Audit.Example.ResiliencePipeline](../../Examples/Beskar.Audit.Example.ResiliencePipeline/Program.cs) and [Beskar.Audit.Example.SecurityOps](../../Examples/Beskar.Audit.Example.SecurityOps/Program.cs).
