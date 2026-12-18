# Beskar.Audit Documentation

High-throughput, NativeAOT-compatible, source-generated auditing framework for .NET built on `Beskar.Memory`.

## Packages

| Package | Role |
| --- | --- |
| `Beskar.Audit.Contracts` | Lightweight primitives (`Beskar.Memory`), attributes, enums, models, and interfaces. Safe to reference from domain libraries. |
| `Beskar.Audit` | Core recorder, redaction, AES-256-GCM crypto-shredding, hash chains, checkpoints, hydration, time-travel, live streaming, anomaly detection, upcasting, exports, telemetry, and bundled Roslyn source generator. |
| `Beskar.Audit.Sinks` | In-memory, rotating NDJSON file, composite, filtered, buffered, sharded, sampling, burst-deduplicating, resilient (WAL failover), and HMAC webhook sinks. |
| `Beskar.Audit.EntityFrameworkCore` | `SaveChanges` interceptor, scoped/factory sinks, chunked parameterized bulk insert, transactional outbox relay, durable Master-KEK subject key store, and query/checkpoint/purge reader. |
| `Beskar.Audit.Mqtt` | NativeAOT `Beskar.Mqtt` client sink, push receiver, distributed `IAuditLiveStream`, NDJSON batching, MQTT 5.0 HMAC-SHA256 signing, and broker-side `MqttServer` ingestion bridge. |
| `Beskar.Audit.PostgreSql` | Native binary `COPY` ingestion, range-partitioned monthly table DDL, `snake_case` layout support, keyset cursor reader, checkpoints, and retention purging over `NpgsqlDataSource`. |

## Minimal Setup

```csharp
[AuditEvent(
   "guild.member.banned",
   Category = "moderation",
   Severity = AuditSeverity.Warning,
   Template = "{ActorId} banned {MemberId} ({Reason})")]
public readonly partial record struct MemberBannedEvent(
   [property: AuditScope("guild")] string GuildId,
   [property: AuditActor] string ActorId,
   [property: AuditTarget] string MemberId,
   string Reason);
```

```csharp
services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink(registerAsReader: true);

await recorder.ForGuild("g-42").MemberBannedAsync("u-mod", "u-raider", "Spam");
```

## Feature Guides

### Core
- [Events & Source Generator](Core/Events-And-Source-Generator.md) — `[AuditEvent]`, role markers, generated scope facades, catalog, diagnostics (`BA0001`–`BA0012`).
- [Auto-Diffs](Core/Auto-Diffs.md) — `[AuditDiff]`, `RecordDiffAsync`, collection and dictionary diffing.
- [Context & Operations](Core/Context-And-Operations.md) — `AuditAmbientContext`, enrichers, nested `BeginOperation` trees.
- [Localization](Core/Localization.md) — compile-time multi-language templates, split partials, assembly packs, BCP-47 fallback, `Accept-Language`.
- [Privacy & Crypto-Shredding](Core/Privacy-And-Crypto-Shredding.md) — redaction, keyed HMAC hashing, AES-256-GCM per-subject GDPR erasure.
- [Hash Chains & Checkpoints](Core/Hash-Chains-And-Checkpoints.md) — per-scope SHA-256 chains, HMAC/ECDSA P-256 checkpoints, O(delta) verification.
- [Querying & Governance](Core/Querying-And-Governance.md) — `AuditQuery`, keyset cursors, tenant isolation, meta-audited reads, retention & legal holds.
- [Batch Hydration](Core/Batch-Hydration.md) — zero-N+1 entity resolution, TTL/negative caching, boundary-safe UI message formatting.
- [Time-Travel](Core/Time-Travel.md) — point-in-time state replay, snapshot diffs, single-field history.
- [Streaming & Anomalies](Core/Streaming-And-Anomalies.md) — live filtered subscriptions, sliding-window rules (`AntiNuke`, `CredentialStuffing`).
- [Upcasting](Core/Upcasting.md) — immutable schema evolution (`v1 -> v2 -> v3`) without breaking hash chains.
- [Export & Telemetry](Core/Export-And-Telemetry.md) — NDJSON, formula-safe CSV, CEF:0, OpenTelemetry `Meter` & `ActivitySource`.

### Sinks
- [Built-In Sinks & Routing](Sinks/Built-In-Sinks.md) — `InMemoryAuditSink`, `NullAuditSink`, `FileAuditSink`, `CompositeAuditSink`, `FilteredAuditSink`.
- [Buffering & Sharding](Sinks/Buffering-And-Sharding.md) — `BufferedAuditSink`, `ShardedBufferedAuditSink`, overflow policies.
- [Shaping, Resilience & Webhooks](Sinks/Shaping-And-Resilience.md) — sampling, burst coalescing, retries, circuit breaker, disk WAL replay, HMAC webhooks.

### Adapters
- [Entity Framework Core](Adapters/EntityFrameworkCore.md) — model config, `SaveChanges` interceptor, bulk insert, outbox, Master-KEK key store.
- [MQTT (`Beskar.Mqtt`)](Adapters/Mqtt.md) — client sink, push receiver, distributed `IAuditLiveStream`, HMAC-SHA256 signing, and `MqttServer` broker ingestion.
- [PostgreSQL](Adapters/PostgreSql.md) — binary `COPY`, monthly range partitions, `snake_case`, native `NpgsqlDataSource` reader.

## Runnable Examples
All examples live under `../Examples/` and run directly with `dotnet run --project Examples/<Name>`:
- `Beskar.Audit.Example.Core`
- `Beskar.Audit.Example.Localization`
- `Beskar.Audit.Example.EntityFrameworkCore`
- `Beskar.Audit.Example.Mqtt`
- `Beskar.Audit.Example.PostgreSql` (includes `docker-compose.yml` for PostgreSQL 17)
- `Beskar.Audit.Example.ResiliencePipeline`
- `Beskar.Audit.Example.Upcasting`
- `Beskar.Audit.Example.SecurityOps`
- `Beskar.Audit.Example.TamperForensics`
- `Beskar.Audit.Example.TimeTravel`
