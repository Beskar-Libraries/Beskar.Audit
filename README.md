<h1>
<p align="center">
   <img src="https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Audit/master/Resources/banner.png" alt="Logo" width="256" />
   <br />
   Beskar.Audit
</p>
</h1>
<p align="center">
   Fast, <code>.NET 11</code> native, high-performance, low-allocation auditing framework.<br/>
   Built for modern <code>C#</code> with compile-time source generation, cryptographic hash chains, GDPR crypto-shredding, localization, and pluggable storage/transport adapters.<br/>
   NativeAOT-compatible core with no external runtime dependencies besides <b>Beskar</b>.<br/><br/>
   <a href="#about">About</a>
   ·
   <a href="#nuget-packages-overview">NuGet Packages</a>
   ·
   <a href="#quick-start">Quick Start</a>
   ·
   <a href="#api-overview">API Overview</a>
   ·
   <a href="#roslyn-source-generator">Source Generator</a>
   ·
   <a href="#sinks--adapters-comparison">Sinks & Adapters</a>
   ·
   <a href="#examples">Examples</a>
   ·
   <a href="#documentation">Documentation</a>
   ·
   <a href="#performance-benchmarks">Performance</a>
</p>
<br/>

---
<br/>

![.NET 11](https://img.shields.io/badge/.NET-11.0-blueviolet)
![Code Poetry](https://img.shields.io/badge/code-is_poetry-orange)
![Issues](https://img.shields.io/github/issues/Beskar-Libraries/Beskar.Audit)
![Repo Size](https://img.shields.io/github/repo-size/Beskar-Libraries/Beskar.Audit.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Audit/master/LICENSE.md)

## About

Main reasons for why you should consider using `Beskar.Audit` for your next **Auditing**, **Compliance**, or **Event Forensics** use case:

- Made with passion and love for the craft.
- Built for modern **`.NET 11`** using `C#` and designed to be highly performant, low-allocation, NativeAOT-compatible, and easy to use.
- **Extreme Performance**: Up to **2.0M** source-generated events/s single-threaded, **6.3M** lock-free sharded hash-chained records/s, **52.9M** localized messages/s, **~971K** signed MQTT records/s over TCP QoS 1, and **0 B** allocations for NDJSON line writes and MQTT HMAC-SHA256 signing/verification.
- **Roslyn Incremental Source Generator**: Compile-time `[AuditEvent]` and `[AuditDiff]` code generation producing zero-reflection UTF-8 JSON serializers, strongly-typed scope facades, and localized formatters.
- **Cryptographic Tamper Evidence**: Per-scope SHA-256 hash chains with HMAC-SHA256 and ECDSA P-256 signed checkpoints plus O(delta) verification.
- **Privacy & GDPR Crypto-Shredding**: Declarative `[AuditRedact]`, `[AuditHash]`, `[AuditIgnore]`, and `[AuditPersonalData]` backed by AES-256-GCM per-subject DEKs (with optional Master KEK wrapping) for instant GDPR erasure without breaking hash chains.
- **Compile-Time Localization**: Multi-language message templates (`[AuditTemplate]`, split partial files, assembly packs) with BCP-47 fallback and HTTP `Accept-Language` resolution.
- **Zero-N+1 Hydration & Time-Travel**: Batched entity resolution with TTL/negative caching and point-in-time entity state reconstruction from diff histories.
- **Real-Time Ops & Compliance Exports**: Live filtered subscriptions, sliding-window anomaly detection (`AntiNuke`, `CredentialStuffing`), immutable schema upcasting, and streaming NDJSON, formula-safe CSV, and CEF:0 SIEM exports.
- **Pluggable Sinks & Adapters**: Rotating NDJSON files, multi-core sharded buffering, trace-consistent sampling, burst coalescing, circuit-breaker WAL failover, HMAC webhooks, Entity Framework Core, native PostgreSQL binary `COPY` + monthly partitioning, and `Beskar.Mqtt` client/broker transport.
- **Native OpenTelemetry & Metrics**: Built-in `System.Diagnostics.Metrics` (`Beskar.Audit`) and `ActivitySource` spans for recording, write durations, and anomaly alerts, plus metric helpers for wiring sink batch/buffer/retry/drop callbacks.
- **Comprehensive Test Suite**: Covered by automated deterministic tests (221) across all 7 test projects (contracts, core, source generator, sinks, Entity Framework Core, PostgreSQL, and MQTT).
- **No external runtime dependencies** in core besides .NET and Beskar.

---

## NuGet packages overview

| Package / Project | Description | NuGet Link |
| :--- | :--- | :--- |
| **Beskar.Audit** | Core recorder, redaction, AES-256-GCM crypto-shredding, hash chains, checkpoints, hydration, time-travel, live streaming, anomaly detection, upcasting, exports, telemetry, `Beskar.Audit.Sinks`, and bundled Roslyn source generator. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.svg)](https://www.nuget.org/packages/Beskar.Audit/) |
| **Beskar.Audit.Contracts** | Lightweight primitives (`Beskar.Memory`), attributes, enums, models, and interfaces. Safe to reference from domain libraries. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.Contracts.svg)](https://www.nuget.org/packages/Beskar.Audit.Contracts/) |
| **Beskar.Audit.Sinks** | In-memory, rotating NDJSON file, composite, filtered, buffered, sharded, sampling, burst-deduplicating, resilient (disk WAL failover), and signed HMAC webhook sinks. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.Sinks.svg)](https://www.nuget.org/packages/Beskar.Audit.Sinks/) |
| **Beskar.Audit.EntityFrameworkCore** | EF Core model configuration, automatic `SaveChanges` interceptor, scoped/factory sinks, chunked parameterized bulk insert, transactional outbox relay, durable Master-KEK key store, and query/checkpoint/purge reader. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.EntityFrameworkCore.svg)](https://www.nuget.org/packages/Beskar.Audit.EntityFrameworkCore/) |
| **Beskar.Audit.PostgreSql** | NativeAOT PostgreSQL adapter with binary `COPY` ingestion, monthly range-partitioned DDL, `snake_case` layout support, keyset cursor reader, checkpoints, and retention purging over `NpgsqlDataSource`. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.PostgreSql.svg)](https://www.nuget.org/packages/Beskar.Audit.PostgreSql/) |
| **Beskar.Audit.Mqtt** | NativeAOT `Beskar.Mqtt` transport adapter with hierarchical topic publishing, NDJSON batching, client receivers, distributed `IAuditLiveStream`, MQTT 5.0 HMAC-SHA256 signing, and broker-side `MqttServer` ingestion. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Audit.Mqtt.svg)](https://www.nuget.org/packages/Beskar.Audit.Mqtt/) |

---

## Quick Start

`Beskar.Audit` provides composable layers depending on your application and storage needs.

### Source-Generated Events & Hash Chains (Core)
> **What it's worth:** Zero-reflection audit recording with compile-time UTF-8 serialization, strongly-typed scope facades,
> automatic redaction/encryption, and cryptographic tamper-evident hash chains out of the box.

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
var services = new ServiceCollection();

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink(registerAsReader: true);

await using var provider = services.BuildServiceProvider();
var recorder = provider.GetRequiredService<IAuditRecorder>();
var reader = provider.GetRequiredService<IAuditReader>();

await recorder.ForGuild("g-42").MemberBannedAsync("u-mod", "u-raider", "Spam");

var proof = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-42"));
Console.WriteLine($"Chain valid: {proof.IsValid} ({proof.VerifiedCount} record(s))");
```

### Entity Framework Core (Automatic `SaveChanges` & Outbox)
> **What it's worth:** Atomic domain + audit persistence inside the same database transaction across SQLite, PostgreSQL,
> SQL Server, and MySQL, with automatic entity diff interception, transactional hash chains, and at-least-once outbox relay.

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
// In DbContext.OnModelCreating:
modelBuilder.ConfigureBeskarAudit(o => o.IndexProfile = AuditIndexProfile.Full);

// In DI setup:
services.AddBeskarAudit()
   .AddEfCoreFactorySink<AppDbContext>(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
   }, registerAsReader: true)
   .AddEfCoreSaveChangesInterceptor(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
   });

services.AddDbContextFactory<AppDbContext>((sp, opts) =>
   opts.UseSqlite(connectionString)
      .AddInterceptors(sp.GetRequiredService<BeskarAuditSaveChangesInterceptor>()));
```

### High-Throughput PostgreSQL (Binary `COPY` & Monthly Partitions)
> **What it's worth:** NativeAOT PostgreSQL ingestion bypassing ORM overhead via binary `COPY ... FROM STDIN`,
> paired with multi-core lock-free per-shard hash chaining and O(1) monthly partition drops.

```csharp
var schema = new PostgresAuditSchemaOptions
{
   Schema = "audit",
   EntriesTableName = "audit_logs",
   IndexProfile = PostgresAuditIndexProfile.HighThroughput,
   UseSnakeCaseColumnNames = true
};

await using var dataSource = NpgsqlDataSource.Create(connectionString);
await PostgresAuditSchemaSql.EnsureSchemaAsync(dataSource, schema, partitioned: true);
await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(dataSource, DateTimeOffset.UtcNow, monthsCount: 6, schema.EntriesTableName, schema.Schema);

var copySink = new PostgresCopyAuditSink(dataSource, schema);

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.PerShard)
   .AddShardedBufferedSink(copySink, o =>
   {
      o.ShardCount = 8;
      o.MaxBatchSize = 512;
      o.AssignHashChainPerShard = true;
   })
   .AddPostgresReader(dataSource, o =>
   {
      o.Schema = schema.Schema;
      o.EntriesTableName = schema.EntriesTableName;
      o.UseSnakeCaseColumnNames = true;
   });
```

### Distributed Auditing Over `Beskar.Mqtt` (Client & Broker)
> **What it's worth:** Stream signed, topic-routed audit events across microservices and edge nodes over any `Beskar.Mqtt`
> transport (TCP, WebSockets, QUIC, Memory, Named Pipes, UDS), with zero-loopback ingestion directly on `MqttServer`.

```csharp
// Broker-side wiretap ingestion with HMAC-SHA256 enforcement:
using var bridge = mqttServer.AddAuditIngestion(centralSink, new MqttServerAuditOptions
{
   HmacSecret = sharedSecret,
   ConsumeMatchedMessages = false,
   BlockInvalidMessages = true
});

// Producer service:
services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddMqttSink(producerClient, o => o.HmacSecret = sharedSecret);

// Live dashboard subscriber filtered by scope:
await foreach (var record in dashboardClient.SubscribeAuditStreamAsync(
   options: new MqttAuditReceiverOptions { HmacSecret = sharedSecret },
   scopeFilter: new AuditScopeKey("guild", "g-42"),
   ct: ct))
{
   Console.WriteLine($"{record.EventCode}: {record.Message}");
}
```

---

## API Overview

`Beskar.Audit` separates contracts from runtime engines and adapters so domain assemblies stay lightweight:

### Core Contracts & Interfaces

* `IAuditRecorder` - Records typed `[AuditEvent]` structs, `[AuditDiff]` snapshots, raw events, and nested `BeginOperation` trees.
* `IAuditSink` / `IAuditFlushableSink` - Composable persistence, buffering, shaping, failover, and transport destinations.
* `IAuditReader` - Indexed, keyset-paginated queries (`AuditQuery`, `AuditCursor`), counting, and hash-chain verification.
* `IAuditPurgeable` - Category/severity retention purging with `LegalHoldScopes` protection.
* `IAuditCheckpointStore` / `IAuditCheckpointSigner` - Cryptographic checkpoint anchoring (HMAC-SHA256 and ECDSA P-256).
* `IAuditLiveStream` - Real-time filtered publish/subscribe streams (in-process `AuditLiveStream` or distributed `MqttAuditLiveStream`).

> [!IMPORTANT]
> **Domain Layer Isolation (`Beskar.Audit.Contracts`)**
> Reference only `Beskar.Audit.Contracts` from shared domain/model projects to keep them free of sink, database, and transport dependencies.
> Reference `Beskar.Audit` in application/service projects to pull in the core engine and bundled Roslyn source generator.

### High-Level Capabilities

* **Auto-Diffs & Time-Travel**: Compile-time before/after diffs (`[AuditDiff]`) and deterministic point-in-time state replay (`AuditTimeTravel` / `AuditTimeTravelExtensions`).
* **Privacy & GDPR Erasure**: `[AuditRedact]`, keyed `[AuditHash]`, `[AuditIgnore]`, and `[AuditPersonalData]` AES-256-GCM crypto-shredding via `IAuditSubjectKeyStore`.
* **Multi-Language Formatting**: Compile-time templates (`[AuditTemplate]`, `[assembly: AuditEventTemplate(...)]`) with BCP-47 fallback and HTTP `Accept-Language` parsing.
* **Batch Hydration & Tenant Isolation**: Zero-N+1 entity card resolution (`AuditBatchHydrator`, `CachingAuditBatchEntityResolver`), `ScopedAuditReader`, and meta-audited `AuditingAuditReader`.
* **Resilience, Shaping & Anomaly Detection**: `ShardedBufferedAuditSink`, `SamplingAuditSink`, `BurstDeduplicatingAuditSink`, `ResilientAuditSink` (retries, circuit breaker, local disk WAL + replay), `AuditAnomalyEngine`, and `AuditExporter` (NDJSON, formula-safe CSV, CEF:0).

For more details, see the [Documentation Overview](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/README.md).

---

## Roslyn Source Generator

`Beskar.Audit` bundles an incremental `netstandard2.0` Roslyn source generator (`Beskar.Audit.Generator`) that shifts serialization, metadata extraction, diffing, and localization to compile time:

* **`[AuditEvent]`**: Generates reflection-free UTF-8 `WritePayloadJson` / `TryReadPayloadJson`, role extraction (`[AuditScope]`, `[AuditActor]`, `[AuditTarget]`, `[AuditSubject]`), typed scope facades (`recorder.ForGuild(...)`), `AuditEventCatalog`, and compile-time diagnostics (`BA0001`–`BA0012`).
* **`[AuditDiff]`**: Generates allocation-conscious before/after diffing across scalar properties, nested types, collections, and dictionaries while honoring privacy attributes.
* **`[AuditTemplate]` & `[assembly: AuditEventTemplate]`**: Generates zero-reflection localized `FormatMessage(language, redactor)` switch tables directly from attributes or assembly localization packs.

---

## Sinks & Adapters Comparison

Compose or swap storage and transport backends dynamically without altering domain recording code:

| Sink / Adapter | Queryable | Target Scope | Best For |
| :--- | :---: | :---: | :--- |
| **InMemoryAuditSink** | Yes | In-Process | Deterministic unit tests, local tools, and bounded diagnostic rings |
| **FileAuditSink** | Yes | Local Disk | Rolling append-only NDJSON logs with crash-safe retention purging |
| **EfCoreAuditSink / FactorySink** | Yes | Relational DB | Transactional domain + audit writes, automatic `SaveChanges` diffs, and outbox relay |
| **PostgresCopyAuditSink** | Yes (`PostgresAuditReader`) | PostgreSQL | Ultra-high-throughput NativeAOT binary `COPY` ingestion with monthly range partitions |
| **MqttAuditSink / ServerBridge** | Stream (`IAuditLiveStream`) | Distributed / Edge | Real-time pub/sub audit shipping and broker-level ingestion over `Beskar.Mqtt` |
| **WebhookAuditSink** | No | HTTP / SIEM | Signed HMAC-SHA256 JSON/NDJSON delivery to external collectors and SIEM platforms |

> [!CAUTION]
> **Security Guidance — Cryptographic Keys & Transport Protection**
>
> Never hardcode `masterKek32` (Master KEK), keyed redactor secrets, checkpoint signing keys, or MQTT/webhook `HmacSecret` values in source code; load them from a dedicated secret manager or HSM/KMS.
> When shipping audit records over `Beskar.Audit.Mqtt` or `WebhookAuditSink` across untrusted networks, always combine **TLS** with **HMAC-SHA256 signing** (`MqttProtocolVersion.V50`) and enable hash chains + signed checkpoints for tamper-evident storage.

---

## Examples

We provide 10 runnable example projects demonstrating core features, adapters, and production pipelines:

All examples: [**Root Folder**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples)

- [**Core Showcase**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.Core): End-to-end walkthrough of `[AuditEvent]`, `[AuditDiff]`, ambient context, grouped operations, time-travel, GDPR crypto-shredding, hash-chain verification, batch hydration, anti-nuke anomaly detection, and CEF:0 export.
- [**Multi-Language Localization**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.Localization): Compile-time translations via `[AuditTemplate]`, split partial files, assembly `[assembly: AuditEventTemplate]` packs, BCP-47 fallback, `Accept-Language` resolution, runtime CMS overrides, localized CSV export, and hydrated UI rendering.
- [**Entity Framework Core**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.EntityFrameworkCore): SQLite walkthrough of `ConfigureBeskarAudit`, `BeskarAuditSaveChangesInterceptor`, atomic rollbacks, transactional hash chains, bulk insert, outbox relay, Master-KEK subject key store, signed checkpoints, and retention purging with legal holds.
- [**PostgreSQL High-Throughput**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.PostgreSql): Native binary `COPY` ingestion paired with `ShardedBufferedAuditSink`, monthly range partitioning, `snake_case` columns, signed checkpoints, and a ready-to-run `docker-compose.yml` for PostgreSQL 17.
- [**MQTT Client & Broker (`Beskar.Mqtt`)**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.Mqtt): Embedded `Beskar.Mqtt.Server` wiretap ingestion with topic-bound HMAC-SHA256 enforcement, source-generated event publishing, buffered NDJSON batches, scope-filtered live streaming, forged-message blocking, and hash-chain verification across the wire.
- [**Resilience Pipeline**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.ResiliencePipeline): Demonstrates `BurstDeduplicatingAuditSink`, `SamplingAuditSink`, `FilteredAuditSink`, signed `WebhookAuditSink`, and `ResilientAuditSink` circuit-breaker disk WAL spillover and recovery replay.
- [**Schema Upcasting**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.Upcasting): Evolving audit schemas (`v1 -> v2 -> v3`) on read without mutating immutable stored records or breaking SHA-256 hash chains.
- [**Security Operations & SIEM**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.SecurityOps): Multi-subscriber `AuditLiveStream`, real-time `CredentialStuffing` and privilege-escalation rules, tenant isolation (`ScopedAuditReader`), meta-audited reads (`AuditingAuditReader`), and OpenTelemetry `Meter` & `ActivitySource` tracing.
- [**Tamper Forensics & Offline Proofs**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.TamperForensics): Rotating NDJSON audit segments, ECDSA P-256 checkpoint signing, offline public-key PEM verification, insider disk tamper detection, and formula-safe CSV export.
- [**Time-Travel State Replay**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples/Beskar.Audit.Example.TimeTravel): Reconstructing point-in-time entity state from `[AuditDiff]` chains, comparing historical snapshots, and inspecting single-field histories.

---

## Documentation

You can find detailed documentation for `Beskar.Audit` [here](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/README.md).

- [**Core Guides**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Documentation/Core):
  - [Events & Source Generator](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Events-And-Source-Generator.md)
  - [Auto-Diffs](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Auto-Diffs.md)
  - [Context & Operations](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Context-And-Operations.md)
  - [Localization](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Localization.md)
  - [Privacy & Crypto-Shredding](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Privacy-And-Crypto-Shredding.md)
  - [Hash Chains & Checkpoints](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Hash-Chains-And-Checkpoints.md)
  - [Querying & Governance](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Querying-And-Governance.md)
  - [Batch Hydration](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Batch-Hydration.md)
  - [Time-Travel](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Time-Travel.md)
  - [Streaming & Anomalies](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Streaming-And-Anomalies.md)
  - [Upcasting](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Upcasting.md)
  - [Export & Telemetry](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Export-And-Telemetry.md)
- [**Sink Guides**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Documentation/Sinks):
  - [Built-In Sinks & Routing](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Sinks/Built-In-Sinks.md)
  - [Buffering & Sharding](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Sinks/Buffering-And-Sharding.md)
  - [Shaping, Resilience & Webhooks](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Sinks/Shaping-And-Resilience.md)
- [**Adapter Guides**](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Documentation/Adapters):
  - [Entity Framework Core](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Adapters/EntityFrameworkCore.md)
  - [PostgreSQL](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Adapters/PostgreSql.md)
  - [MQTT (`Beskar.Mqtt`)](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Adapters/Mqtt.md)

Or you can find examples directly [here](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Examples).

---

## Performance Benchmarks

Engineered from the ground up for maximum throughput and minimum allocation overhead.

> [!NOTE]
> **Computer Specs:**<br/>
> CPU: AMD Ryzen 9 9950X3D2 (16 cores / 32 threads),
> Memory: 64 GB DDR5,
> Runtime: `.NET 11.0.0` (`X64 RyuJIT x86-64-v4`)
>
> **Method:** BenchmarkDotNet `ShortRun` (`[MemoryDiagnoser]`), local loopback / SQLite WAL / Docker PostgreSQL 17.<br/>
> **Note:** Benchmarks are subject to change as the library evolves. Reproduce via [`Benchmarks/`](https://github.com/Beskar-Libraries/Beskar.Audit/tree/master/Benchmarks).

### Core & Sinks

| Operation | Mean | Effective Rate | Allocated |
| :--- | ---: | :--- | ---: |
| **Localized Message Formatting** (`en` / `de`) | 18.9 ns / 21.6 ns | **52.9M / 46.2M msg/s** | 120 B / 128 B |
| **SHA-256 Record Hash** (`Sha256AuditHasher`) | 295.7 ns | **3.38M hashes/s** | 152 B |
| **NDJSON Line Write** (`AuditRecordJsonCodec.WriteLine`) | 477.5 ns | **2.09M lines/s** | **0 B** |
| **Record Event — Plain** (source-generated, 1 thread) | 499.6 ns | **2.00M events/s** | 776 B |
| **Record Auto-Diff** (`[AuditDiff]` `RecordDiffAsync`) | 683.3 ns | **1.46M diffs/s** | 728 B |
| **Record Event — SHA-256 Hash-Chained** (`InRecorder`) | 1.02 µs | **978K events/s** | 1.21 KB |
| **Record Event — AES-256-GCM Crypto-Shredded + Chained** | 1.94 µs | **516K events/s** | 1.51 KB |
| **Hash-Chain Verification** (1,000 records + checkpoint) | 923.3 µs | **1.08M rec/s** | 152.4 KB |
| **Compliance Export** (1,000 records: CEF:0 / NDJSON / CSV) | 133.9 µs / 229.1 µs / 502.1 µs | **7.47M / 4.36M / 1.99M rec/s** | 625 / 141 / 289 KB |
| **Buffered Sink** (1,000-record batch + flush) | 86.6 µs | **11.5M rec/s** | 4.17 KB |
| **Sharded Buffered Sink + Lock-Free Hash Chain** (1,000 batch) | 158.0 µs | **6.33M rec/s** | 405.0 KB |
| **Rolling NDJSON File Sink** (1,000-record batch to disk) | 2.06 ms | **485K rec/s** | 136.7 KB |

### Adapters (MQTT, Entity Framework Core & PostgreSQL)

| Adapter / Operation | Mean | Effective Rate | Allocated |
| :--- | ---: | :--- | ---: |
| **MQTT HMAC-SHA256** (sign / verify) | 361.6 ns / 490.2 ns | **2.77M / 2.04M ops/s** | **0 B** |
| **MQTT Wire Serialize** (single / 100-record NDJSON batch) | 290.8 ns / 27.7 µs | **3.44M / 3.60M rec/s** | 496 B / 46.9 KB |
| **MQTT Publish** (100-rec NDJSON batch, TCP + QoS 1 + HMAC) | 103.0 µs | **971K rec/s** | 57.8 KB |
| **MQTT Broker Ingestion** (100-rec `MqttServerAuditBridge`, HMAC) | 121.9 µs | **821K rec/s** | 120.0 KB |
| **MQTT End-to-End Pub/Sub** (100-rec client -> broker -> receiver) | 140.4 µs | **712K rec/s** | 177.5 KB |
| **EF Core Subject DEK Lookup** (Master-KEK wrapped, SQLite) | 7.95 ns | **125.8M lookups/s** | 24 B |
| **EF Core Keyset Page** (50 rows, SQLite WAL) | 273.6 µs | **3.65K pages/s** | 158.1 KB |
| **EF Core Batch Insert** (250 rows, SQLite WAL) | 10.09 ms | **24.8K rows/s** | 5.71 MB |
| **PostgreSQL Keyset Page** (50 rows, partitioned PG 17) | 779.4 µs | **1.28K pages/s** | 65.3 KB |
| **PostgreSQL Binary `COPY`** (1,000 rows, Docker PG 17) | 48.73 ms | **20.5K rows/s** *(~190K marginal)* | 353.9 KB (`0 Gen0`) |

---

## Key Aspects

`Beskar.Audit` is a high-performance, low-allocation auditing framework built for modern **.NET 11** using C#.
It pairs compile-time Roslyn source generation with span-first `Beskar.Memory` primitives for zero-reflection serialization, cryptographic tamper evidence, and pluggable storage/transport adapters.

- **Unified Abstractions**: Record typed domain events once and route them seamlessly across in-memory stores, NDJSON files, EF Core, PostgreSQL binary `COPY`, `Beskar.Mqtt`, or signed SIEM webhooks.
- **Modern .NET 11 Stack**: Built on `Span<T>`, `ReadOnlySpan<T>`, `IBufferWriter<T>`, `Channel<T>`, pooled buffers, and NativeAOT-compatible codecs with zero reflection in hot paths.
- **Roslyn Incremental Source Generator**: Compile-time serialization, auto-diffing, typed scope facades, and multi-language templates with diagnostics (`BA0001`–`BA0012`).
- **Tamper-Evident & GDPR-Compliant**: Per-scope SHA-256 hash chains, HMAC/ECDSA P-256 signed checkpoints, and AES-256-GCM per-subject crypto-shredding.
- **Resilient Pipelines**: Lock-free multi-core sharded buffering, trace-consistent sampling, burst coalescing, retries, circuit breaking, and local disk WAL spillover with replay.
- **Native OpenTelemetry & Metrics**: Built-in `System.Diagnostics.Metrics` (`Beskar.Audit`) and `ActivitySource` spans for recorded events, write durations, and anomaly alerts, plus metric helpers for sink batch, buffer, retry, and drop callbacks. See [Export & Telemetry](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/Documentation/Core/Export-And-Telemetry.md).

---

## License

Beskar.Audit is free and open-source software licensed under the [MIT License](https://github.com/Beskar-Libraries/Beskar.Audit/blob/master/LICENSE.md).

Disclaimer: Beskar.Audit is an independent, free, open-source software project and is not affiliated with, endorsed by, or sponsored by The Walt Disney Company or Lucasfilm Ltd.
