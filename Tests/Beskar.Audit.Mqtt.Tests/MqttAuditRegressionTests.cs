using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Mqtt.DependencyInjection;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class MqttAuditRegressionTests
{
   [Test]
   public async Task UnscopedRecordWithScopeTypeFormatsAsGlobalTopicAndRejectsDollarPrefix()
   {
      var convention = AuditMqttTopicConvention.Default;
      var rawUnscoped = MqttTestHarness.CreateRecord(
         eventCode: "billing.raw",
         category: "billing",
         scopeType: "billing",
         scopeId: null);

      var topic = convention.FormatTopic(rawUnscoped);

      await Assert.That(topic).IsEqualTo("beskar/audit/global/_/billing/billing.raw");
      await Assert.That(convention.BuildScopeFilter(AuditScopeKey.Global)).IsEqualTo("beskar/audit/global/_/#");
      await Assert.That(() => new AuditMqttTopicConvention("$SYS/audit")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("/$share/audit")).Throws<ArgumentException>();
   }

   [Test]
   public async Task TryDeserializePayloadAcceptsPrettyPrintedSingleJsonObject()
   {
      var prettyJson =
         """
         {
            "code": "ops.pretty",
            "cat": "ops",
            "ver": 1,
            "sev": 1,
            "pl": "{\"ok\":true}"
         }
         """u8;

      var destination = new List<AuditRecord>();
      var ok = AuditMqttWireCodec.TryDeserializePayload(prettyJson, destination, out var failedLines);

      await Assert.That(ok).IsTrue();
      await Assert.That(failedLines).IsEqualTo(0);
      await Assert.That(destination.Count).IsEqualTo(1);
      await Assert.That(destination[0].EventCode).IsEqualTo("ops.pretty");
   }

   [Test]
   public async Task SingleNdjsonBatchChunksOversizedBatchesIntoReceiverAcceptedMessages()
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("chunk-pub");
      var subscriber = await harness.ConnectClientAsync("chunk-sub");

      var targetSink = new InMemoryAuditSink();
      var receivedPayloads = 0;

      await using var receiver = new MqttAuditClientReceiver(
         subscriber,
         targetSink,
         new MqttAuditReceiverOptions
         {
            OnRejectedMessage = _ => throw new InvalidOperationException("Chunked batch must not be rejected.")
         });

      await receiver.StartAsync();

      using var sink = new MqttAuditSink(
         publisher,
         new MqttAuditSinkOptions
         {
            BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
         });

      var bigValue = new string('x', 1_500_000);
      var bigPayload = $"{{\"blob\":\"{bigValue}\"}}";

      AuditRecord[] records =
      [
         new AuditRecord
         {
            Id = AuditRecordId.NewId(MqttTestHarness.FixedUtc),
            OccurredAtUtc = MqttTestHarness.FixedUtc,
            EventCode = "chunk.one",
            EventVersion = 1,
            Category = "bulk",
            Severity = AuditSeverity.Info,
            PayloadJson = bigPayload
         },
         new AuditRecord
         {
            Id = AuditRecordId.NewId(MqttTestHarness.FixedUtc.AddMilliseconds(1)),
            OccurredAtUtc = MqttTestHarness.FixedUtc.AddMilliseconds(1),
            EventCode = "chunk.two",
            EventVersion = 1,
            Category = "bulk",
            Severity = AuditSeverity.Info,
            PayloadJson = bigPayload
         },
         new AuditRecord
         {
            Id = AuditRecordId.NewId(MqttTestHarness.FixedUtc.AddMilliseconds(2)),
            OccurredAtUtc = MqttTestHarness.FixedUtc.AddMilliseconds(2),
            EventCode = "chunk.three",
            EventVersion = 1,
            Category = "bulk",
            Severity = AuditSeverity.Info,
            PayloadJson = bigPayload
         }
      ];

      await sink.WriteBatchAsync(records);

      var deadline = DateTimeOffset.UtcNow.AddSeconds(5);

      while (DateTimeOffset.UtcNow < deadline)
      {
         receivedPayloads = (int)await targetSink.CountAsync(new AuditQuery());

         if (receivedPayloads >= 3)
         {
            break;
         }

         await Task.Delay(25);
      }

      await Assert.That(sink.TotalMessagesPublished).IsGreaterThanOrEqualTo(2L);
      await Assert.That(sink.TotalRecordsPublished).IsEqualTo(3L);
      await Assert.That(receivedPayloads).IsEqualTo(3);
   }

   [Test]
   public async Task AddMqttSinkCoexistsWithScopedAuditSinkUnderValidateScopes()
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("di-scope-client");

      var services = new ServiceCollection();
      services.AddSingleton<IMqttClient>(client);
      services.AddScoped<IAuditSink, ScopedDummyMqttAuditSink>();

      services.AddBeskarAudit()
         .AddMqttSink(o => o.ThrowOnPublishFailure = false)
         .AddMqttSink(client, o => o.ThrowOnPublishFailure = true);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var concreteSink = provider.GetRequiredService<MqttAuditSink>();

      await Assert.That(concreteSink).IsNotNull();
   }

   [Test]
   public async Task MqttAuditLiveStreamDisposeAsyncWakesFlushAndHandlesConcurrentSubscribe()
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("stream-dispose-client");

      var stream = new MqttAuditLiveStream(client);
      stream.Publish(MqttTestHarness.CreateRecord(eventCode: "stream.dispose"));

      var flushTask = stream.FlushAsync().AsTask();
      await stream.DisposeAsync();
      await flushTask.WaitAsync(TimeSpan.FromSeconds(5));

      var receivedAfterDispose = 0;

      await foreach (var _ in stream.SubscribeAsync())
      {
         receivedAfterDispose++;
      }

      await Assert.That(receivedAfterDispose).IsEqualTo(0);
   }
}
