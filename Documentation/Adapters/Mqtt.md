# MQTT Adapter (`Beskar.Mqtt`)

Package: `Beskar.Audit.Mqtt`

NativeAOT-compatible adapter for publishing and receiving `AuditRecord` streams over `Beskar.Mqtt` clients (`IMqttClient`) and brokers (`MqttServer`) across any transport (TCP, WebSockets, QUIC, Memory, NamedPipes, UDS).

## Topic Convention (`AuditMqttTopicConvention`)

Default hierarchical layout (wildcard-safe; `/`, `+`, `#`, and `\0` are sanitized to `_`):

- Single record: `{prefix}/{scopeType}/{scopeId}/{category}/{eventCode}` (global scopes use `global/_`)
- NDJSON batch: `{prefix}/batch`

Filter builders: `BuildAllFilter()` (`{prefix}/#`), `BuildScopeFilter(scope)`, `BuildScopeTypeFilter(scopeType)`, `BuildCategoryFilter(category)`, `BuildEventCodeFilter(eventCode)`, and `BuildBatchFilter()`.

## Sending (`MqttAuditSink`)

Publishes single JSON (`application/json`) or batched NDJSON (`application/x-ndjson`) payloads over any `IMqttClient`:

```csharp
services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddMqttSink(o =>
   {
      o.TopicConvention = new AuditMqttTopicConvention("beskar/audit");
      o.QualityOfService = QualityOfServiceType.AtLeastOnce;
      o.BatchMode = AuditMqttBatchMode.PerRecord; // PerRecord | SingleNdjsonMessage
      o.IncludeMetadataUserProperties = true;     // audit.id, audit.code, audit.severity, audit.category, audit.scope, audit.trace_id
      o.HmacSecret = sharedSecret;                // MQTT 5.0 x-beskar-signature: sha256=<hex>
      o.ThrowOnPublishFailure = true;             // fail closed so ResilientAuditSink can retry/spill
   });
```

- `BatchMode = AuditMqttBatchMode.SingleNdjsonMessage` packs `WriteBatchAsync` batches into one NDJSON message on `{prefix}/batch` (ideal behind [`BufferedAuditSink`](../Sinks/Buffering-And-Sharding.md)).
- `TopicSelector` overrides the per-record topic when a custom hierarchy is needed.
- Works on both MQTT 5.0 and MQTT 3.1.1 (HMAC signing and metadata headers require MQTT 5.0 user properties).

## Receiving on an `IMqttClient`

### Push Collector (`MqttAuditClientReceiver`)
Subscribes via `SubscribeTopicAsync` (automatically re-subscribes on reconnect) and forwards decoded records to any `IAuditSink` or callback:

```csharp
await using var receiver = await client.StartAuditReceiverAsync(
   targetSink,
   new MqttAuditReceiverOptions
   {
      HmacSecret = sharedSecret,
      Filter = r => r.Severity >= AuditSeverity.Warning,
      FailAckOnError = true
   });
```

DI registration: `.AddMqttClientReceiver(targetSink, configure)`.

### Async Live Stream (`SubscribeAuditStreamAsync` & `MqttAuditLiveStream`)
Stream decoded records directly as an `IAsyncEnumerable<AuditRecord>` (breaking out of the loop unsubscribes automatically):

```csharp
await foreach (var record in client.SubscribeAuditStreamAsync(
   scopeFilter: new AuditScopeKey("guild", "g-42"),
   minSeverity: AuditSeverity.Warning,
   ct: ct))
{
   Console.WriteLine($"{record.EventCode}: {record.Message}");
}
```

- Register `MqttAuditLiveStream` as the active distributed `IAuditLiveStream` via `.AddMqttLiveStream(...)`.
- For raw `Beskar.Mqtt` APIs (`SubscribeStream`, `WaitForMessageAsync`), pass `AuditMqttRecordDecoder.Instance` or `AuditMqttBatchDecoder.Instance`.

## Receiving Directly on `MqttServer` (`MqttServerAuditBridge`)

Hooks directly into `MqttServer.Events.OnPublishIntercept` using zero-allocation `MqttTopicMatcher` matching — no loopback client required:

```csharp
using var bridge = mqttServer.AddAuditIngestion(
   centralSink,
   new MqttServerAuditOptions
   {
      HmacSecret = sharedSecret,
      ConsumeMatchedMessages = false, // false = wiretap & fan out; true = absorb at broker
      BlockInvalidMessages = true,    // rejects forged/malformed publishes with NotAuthorized / PayloadFormatInvalid
      BlockOnSinkError = true         // returns UnspecifiedError PUBACK on sink failure
   });
```

Unrelated MQTT topics on the same broker pass through untouched. Disposing the returned `MqttServerAuditBridge` cleanly detaches the interceptor.

See [Beskar.Audit.Example.Mqtt](../../Examples/Beskar.Audit.Example.Mqtt/Program.cs).
