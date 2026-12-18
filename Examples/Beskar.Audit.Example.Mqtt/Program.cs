using System.Net;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Example.Mqtt.Events;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.Mqtt.DependencyInjection;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Server;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Microsoft.Extensions.DependencyInjection;

// Demo secret only — load from a secret vault or KMS in production.
const string sharedHmacSecret = "beskar-mqtt-demo-hmac-secret-2026";
var convention = new AuditMqttTopicConvention("beskar/audit");
var hasher = Sha256AuditHasher.Instance;

Console.WriteLine("=== Beskar.Audit + Beskar.Mqtt End-to-End Demo ===");
Console.WriteLine();

await using var mqttServer = MqttServerFactory.CreateBuilder()
   .UseTcp(new IPEndPoint(IPAddress.Loopback, 0))
   .WithDefaultClientIdGenerator()
   .Build();

var centralStore = new InMemoryAuditSink(hasher: hasher);

using var brokerBridge = mqttServer.AddAuditIngestion(
   centralStore,
   new MqttServerAuditOptions
   {
      TopicConvention = convention,
      HmacSecret = sharedHmacSecret,
      ConsumeMatchedMessages = false,
      BlockInvalidMessages = true,
      OnRejectedMessage = rejected =>
         Console.WriteLine($"[Broker Rejected] {rejected.Reason} on '{rejected.Topic}' from '{rejected.ClientId}'")
   });

var started = await mqttServer.StartAsync();

if (started.Failed)
{
   throw new InvalidOperationException($"Failed to start MQTT server: {started.Error.Detail}");
}

var brokerEndPoint = (IPEndPoint)mqttServer.Listeners[0].LocalAddress;
Console.WriteLine($"1) Embedded Beskar.Mqtt.Server listening on {brokerEndPoint} (broker wiretap + HMAC active)");

var connectOptions = new ConnectOptionsBuilder(brokerEndPoint)
   .WithProtocolVersion(MqttProtocolVersion.V50)
   .WithCleanSession(true)
   .WithTimeout(TimeSpan.FromSeconds(5))
   .Build();

await using var producerClient = MqttClientFactory.CreateTcp();
await using var dashboardClient = MqttClientFactory.CreateTcp();
await using var siemCollectorClient = MqttClientFactory.CreateTcp();

await ConnectOrThrowAsync(producerClient, connectOptions, "service-fleet-api");
await ConnectOrThrowAsync(dashboardClient, connectOptions, "ui-fleet-alpha-dashboard");
await ConnectOrThrowAsync(siemCollectorClient, connectOptions, "siem-collector");

var dashboardReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var alphaFilter = convention.BuildScopeFilter("fleet", "alpha");

using var subWatch = mqttServer.Events.OnSubscribe.Add((ctx, _) =>
{
   if (string.Equals(ctx.TopicFilter, alphaFilter, StringComparison.Ordinal))
   {
      dashboardReady.TrySetResult();
   }
});

var alphaEvents = new List<AuditRecord>();
using var demoCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

var dashboardTask = Task.Run(async () =>
{
   var receiverOpts = new MqttAuditReceiverOptions
   {
      TopicConvention = convention,
      HmacSecret = sharedHmacSecret
   };

   await foreach (var record in dashboardClient.SubscribeAuditStreamAsync(
      topicFilter: alphaFilter,
      options: receiverOpts,
      scopeFilter: new AuditScopeKey("fleet", "alpha"),
      ct: demoCts.Token))
   {
      alphaEvents.Add(record);
      Console.WriteLine($"   [Dashboard fleet:alpha] #{record.ScopeSequence.Value} {record.EventCode} -> {record.Message}");

      if (alphaEvents.Count == 2)
      {
         break;
      }
   }
});

await dashboardReady.Task.WaitAsync(TimeSpan.FromSeconds(5));

var siemStore = new InMemoryAuditSink(hasher: hasher);
var siemAllReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

var siemReceiver = await siemCollectorClient.StartAuditReceiverAsync(
   async (record, meta, ct) =>
   {
      await siemStore.WriteAsync(record, ct);
      Console.WriteLine($"   [SIEM Collector] topic='{meta.Topic}' batch={meta.BatchSize} -> {record.EventCode}");

      if (siemStore.Count >= 5)
      {
         siemAllReceived.TrySetResult();
      }
   },
   new MqttAuditReceiverOptions
   {
      TopicConvention = convention,
      HmacSecret = sharedHmacSecret
   });

Console.WriteLine();
Console.WriteLine("2) Recording source-generated hash-chained events via DI AddMqttSink...");

var services = new ServiceCollection();
services.AddSingleton<IMqttClient>(producerClient);

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddMqttSink(o =>
   {
      o.TopicConvention = convention;
      o.HmacSecret = sharedHmacSecret;
      o.QualityOfService = QualityOfServiceType.AtLeastOnce;
   });

await using var provider = services.BuildServiceProvider();
var recorder = provider.GetRequiredService<IAuditRecorder>();

await recorder.ForFleet("alpha").FirmwareDeployedAsync("ops-marvin", "edge-01", "v2.4.1");
await recorder.ForFleet("alpha").DeviceAlertAsync("watchdog", "edge-01", "TamperSwitch", "Enclosure opened");
await recorder.ForFleet("beta").FirmwareDeployedAsync("ops-marvin", "edge-09", "v2.4.1");

Console.WriteLine();
Console.WriteLine("3) Publishing a buffered NDJSON batch over MQTT (SingleNdjsonMessage)...");

using var batchMqttSink = new MqttAuditSink(producerClient, new MqttAuditSinkOptions
{
   TopicConvention = convention,
   HmacSecret = sharedHmacSecret,
   BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
});

await using var buffered = new BufferedAuditSink(batchMqttSink, new BufferedAuditSinkOptions
{
   MaxBatchSize = 2,
   FlushInterval = TimeSpan.FromMilliseconds(50)
});

await buffered.WriteAsync(new AuditRecord
{
   Id = AuditRecordId.NewId(),
   OccurredAtUtc = DateTimeOffset.UtcNow,
   EventCode = "device.heartbeat.summary",
   EventVersion = 1,
   Category = "telemetry",
   Severity = AuditSeverity.Info,
   ScopeType = "fleet",
   ScopeId = "gamma",
   Message = "Batch telemetry #1"
});

await buffered.WriteAsync(new AuditRecord
{
   Id = AuditRecordId.NewId(),
   OccurredAtUtc = DateTimeOffset.UtcNow,
   EventCode = "device.heartbeat.summary",
   EventVersion = 1,
   Category = "telemetry",
   Severity = AuditSeverity.Info,
   ScopeType = "fleet",
   ScopeId = "gamma",
   Message = "Batch telemetry #2"
});

await buffered.CompleteAndFlushAsync();

await dashboardTask.WaitAsync(TimeSpan.FromSeconds(5));
await siemAllReceived.Task.WaitAsync(TimeSpan.FromSeconds(5));

Console.WriteLine();
Console.WriteLine("4) Attempting unsigned forged publish directly to MQTT broker...");

var forgedResult = await producerClient.PublishAsync(
   PublishOptions.Create()
      .WithTopic("beskar/audit/fleet/alpha/security/forged.admin.grant")
      .WithPayload(AuditMqttWireCodec.SerializeRecord(new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.UtcNow,
         EventCode = "forged.admin.grant",
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Security,
         ScopeType = "fleet",
         ScopeId = "alpha"
      }))
      .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
      .Build());

var forgedStatus = forgedResult.Failed
   ? $"transport error ({forgedResult.Error.Detail})"
   : $"{forgedResult.Success.ReasonCode} (blocked={forgedResult.Success.ReasonCode == PubAckReasonCode.NotAuthorized})";

Console.WriteLine($"   Broker PUBACK: {forgedStatus}");

Console.WriteLine();
Console.WriteLine("5) Verifying SHA-256 hash chain on central broker store...");

var verification = await centralStore.VerifyChainAsync(new AuditScopeKey("fleet", "alpha"));
Console.WriteLine($"   Central store total records : {centralStore.Count} (broker rejected: {brokerBridge.TotalRejectedMessages})");
Console.WriteLine($"   SIEM collector total records: {siemStore.Count}");
Console.WriteLine($"   Dashboard fleet:alpha count : {alphaEvents.Count}");
Console.WriteLine($"   fleet:alpha chain valid     : {verification.IsValid} ({verification.VerifiedCount} records, head={verification.HeadHash.Value[..12]}...)");

await siemReceiver.DisposeAsync();
await producerClient.DisconnectAsync(new DisconnectOptions());
await dashboardClient.DisconnectAsync(new DisconnectOptions());
await siemCollectorClient.DisconnectAsync(new DisconnectOptions());
await mqttServer.StopAsync();

static async Task ConnectOrThrowAsync(IMqttClient client, ConnectOptions template, string clientId)
{
   var opts = new ConnectOptionsBuilder(template.EndPoint)
      .WithClientId(clientId)
      .WithProtocolVersion(template.ProtocolVersion)
      .WithCleanSession(true)
      .WithTimeout(template.Timeout)
      .Build();

   var result = await client.ConnectAsync(opts);

   if (result.Failed)
   {
      throw new InvalidOperationException($"Client '{clientId}' failed to connect: {result.Error.Detail}");
   }
}
