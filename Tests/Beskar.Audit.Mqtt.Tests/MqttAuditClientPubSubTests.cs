using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Networking.Transports.Memory;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class MqttAuditClientPubSubTests
{
   [Test]
   [Timeout(10_000)]
   public async Task SingleRecordAndMetadataRoundTripOverMemoryTransport(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-single");
      var subscriber = await harness.ConnectClientAsync("sub-single");

      var receivedMetadata = new TaskCompletionSource<(AuditRecord Record, MqttAuditReceiveMetadata Meta)>(
         TaskCreationOptions.RunContinuationsAsynchronously);

      var capturedProps = new Dictionary<string, string>(StringComparer.Ordinal);
      using var rawInspector = subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         foreach (var prop in ctx.Message.UserProperties)
         {
            capturedProps[prop.Name] = Encoding.UTF8.GetString(prop.Value.Span);
         }

         return ValueTask.CompletedTask;
      });

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, meta, _) =>
         {
            receivedMetadata.TrySetResult((record, meta));
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher);
      var original = MqttTestHarness.CreateRecord(eventCode: "order.created", category: "commerce", severity: AuditSeverity.Notice);

      await sink.WriteAsync(original, ct);

      var (received, meta) = await receivedMetadata.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(sink.TotalMessagesPublished).IsEqualTo(1);
      await Assert.That(sink.TotalRecordsPublished).IsEqualTo(1);
      await Assert.That(receiver.IsRunning).IsTrue();
      await Assert.That(receiver.TotalMessagesReceived).IsEqualTo(1);
      await Assert.That(receiver.TotalRecordsIngested).IsEqualTo(1);
      await Assert.That(received.Id).IsEqualTo(original.Id);
      await Assert.That(meta.Topic).IsEqualTo("beskar/audit/guild/g-42/commerce/order.created");
      await Assert.That(meta.ContentType).IsEqualTo(AuditMqttHeaderNames.JsonContentType);
      await Assert.That(meta.BatchSize).IsEqualTo(1);
      await Assert.That(capturedProps["audit.code"]).IsEqualTo("order.created");
      await Assert.That(capturedProps["audit.severity"]).IsEqualTo("Notice");
      await Assert.That(capturedProps["audit.scope"]).IsEqualTo("guild:g-42");
      await Assert.That(capturedProps["audit.trace_id"]).IsEqualTo("trace-123");
   }

   [Test]
   [Timeout(10_000)]
   public async Task SingleNdjsonBatchAndPerRecordBatchBothDeliverToTargetSink(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-batch");
      var subscriber = await harness.ConnectClientAsync("sub-batch");

      var targetSink = new InMemoryAuditSink();
      var batchComplete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var expectedCount = 4;

      var trackingSink = new CallbackAuditSink(async (records, token) =>
      {
         await targetSink.WriteBatchAsync(records, token);

         if (targetSink.Count >= expectedCount)
         {
            batchComplete.TrySetResult();
         }
      });

      await using var receiver = await subscriber.StartAuditReceiverAsync(trackingSink, ct: ct);

      using var ndjsonSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      using var perRecordSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.PerRecord
      });

      await ndjsonSink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "batch.one", sequence: 1),
            MqttTestHarness.CreateRecord(eventCode: "batch.two", sequence: 2)
         ],
         ct);

      await perRecordSink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "single.one", sequence: 3),
            MqttTestHarness.CreateRecord(eventCode: "single.two", sequence: 4)
         ],
         ct);

      await batchComplete.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(ndjsonSink.TotalMessagesPublished).IsEqualTo(1);
      await Assert.That(ndjsonSink.TotalRecordsPublished).IsEqualTo(2);
      await Assert.That(perRecordSink.TotalMessagesPublished).IsEqualTo(2);
      await Assert.That(perRecordSink.TotalRecordsPublished).IsEqualTo(2);
      await Assert.That(targetSink.Count).IsEqualTo(4);
      await Assert.That(receiver.TotalMessagesReceived).IsEqualTo(3);
      await Assert.That(receiver.TotalRecordsIngested).IsEqualTo(4);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ScopeWildcardFilterAndHmacValidationRejectForgedMessages(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-sec");
      var subscriber = await harness.ConnectClientAsync("sub-sec");

      const string secret = "shared-mqtt-audit-secret";
      var convention = new AuditMqttTopicConvention("secure/audit");
      var rejected = new List<MqttAuditMessageRejectedEvent>();
      var accepted = new List<AuditRecord>();
      var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var receiverOptions = new MqttAuditReceiverOptions
      {
         TopicConvention = convention,
         HmacSecret = secret,
         FailAckOnError = true,
         OnRejectedMessage = ev =>
         {
            lock (rejected)
            {
               rejected.Add(ev);
            }
         }
      };

      receiverOptions.TopicFilters.Add(convention.BuildScopeFilter("guild", "g-42"));

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            lock (accepted)
            {
               accepted.Add(record);
               done.TrySetResult();
            }

            return ValueTask.CompletedTask;
         },
         receiverOptions,
         ct);

      var forgedPayload = AuditMqttWireCodec.SerializeRecord(
         MqttTestHarness.CreateRecord(eventCode: "forged.unsigned", scopeId: "g-42"));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("secure/audit/guild/g-42/security/forged.unsigned")
            .WithPayload(forgedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("secure/audit/guild/g-42/security/forged.bad-sig")
            .WithPayload(forgedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, "sha256=" + new string('0', 64))
            .Build(),
         ct);

      using var signedSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         TopicConvention = convention,
         HmacSecret = secret
      });

      await signedSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "other.guild", scopeId: "g-99"), ct);
      await signedSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "valid.signed", scopeId: "g-42"), ct);

      await done.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(accepted.Count).IsEqualTo(1);
      await Assert.That(accepted[0].EventCode).IsEqualTo("valid.signed");
      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(2);
      await Assert.That(rejected.Any(r => r.Reason == MqttAuditRejectReason.MissingSignature)).IsTrue();
      await Assert.That(rejected.Any(r => r.Reason == MqttAuditRejectReason.InvalidSignature)).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ReceiverHandlesMalformedPayloadsFilterAndSinkErrorsGracefully(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-err");
      var subscriber = await harness.ConnectClientAsync("sub-err");

      var sinkErrorTcs = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
      var rejectedTcs = new TaskCompletionSource<MqttAuditMessageRejectedEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

      var receiverOptions = new MqttAuditReceiverOptions
      {
         Filter = r => r.Severity >= AuditSeverity.Warning,
         FailAckOnError = true,
         OnRejectedMessage = ev => rejectedTcs.TrySetResult(ev),
         OnSinkError = ex => sinkErrorTcs.TrySetResult(ex)
      };

      await using var receiver = new MqttAuditClientReceiver(subscriber, new FailingAuditSink(), receiverOptions);
      await receiver.StartAsync(ct);
      await receiver.StartAsync(ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/ops/corrupt")
            .WithPayload("{not-valid-json")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "filtered.out", severity: AuditSeverity.Info), ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "triggers.error", severity: AuditSeverity.Critical), ct);

      var rejectedEvent = await rejectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
      var sinkError = await sinkErrorTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(rejectedEvent.Reason).IsEqualTo(MqttAuditRejectReason.MalformedPayload);
      await Assert.That(sinkError.Message).IsEqualTo("Simulated sink failure");
      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(receiver.TotalDecodeErrors).IsEqualTo(1);
      await Assert.That(receiver.TotalSinkErrors).IsEqualTo(1);

      await receiver.StopAsync();
      await Assert.That(receiver.IsRunning).IsFalse();
   }

   [Test]
   [Timeout(10_000)]
   public async Task DisconnectedPublishHonorsThrowOnPublishFailureAndCustomTopicSelector(CancellationToken ct)
   {
      await using var disconnected = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      using var throwingSink = new MqttAuditSink(disconnected, new MqttAuditSinkOptions
      {
         TopicSelector = r => $"custom/{r.EventCode}",
         ThrowOnPublishFailure = true
      });

      var reportedErrors = new List<string>();
      using var tolerantSink = new MqttAuditSink(disconnected, new MqttAuditSinkOptions
      {
         TopicSelector = r => $"custom/{r.EventCode}",
         ThrowOnPublishFailure = false,
         OnPublishError = (topic, _) => reportedErrors.Add(topic)
      });

      var record = MqttTestHarness.CreateRecord(eventCode: "offline.test");

      await Assert.That(async () => await throwingSink.WriteAsync(record, ct)).Throws<InvalidOperationException>();
      await tolerantSink.WriteAsync(record, ct);

      await Assert.That(throwingSink.TotalPublishErrors).IsEqualTo(1);
      await Assert.That(tolerantSink.TotalPublishErrors).IsEqualTo(1);
      await Assert.That(reportedErrors.Count).IsEqualTo(1);
      await Assert.That(reportedErrors[0]).IsEqualTo("custom/offline.test");
   }

   [Test]
   [Timeout(10_000)]
   public async Task TcpTransportAndNativeRecordDecoderRoundTrip(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartTcpAsync();
      var publisher = await harness.ConnectClientAsync("pub-tcp");
      var subscriber = await harness.ConnectClientAsync("sub-tcp");

      var subscribeReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);

      var streamTask = Task.Run(async () =>
      {
         await foreach (var record in subscriber.SubscribeStream("beskar/audit/#", AuditMqttRecordDecoder.Instance, ct: ct))
         {
            return record;
         }

         return null;
      }, ct);

      await subscribeReady;

      using var sink = new MqttAuditSink(publisher);
      var original = MqttTestHarness.CreateRecord(eventCode: "tcp.verified");
      await sink.WriteAsync(original, ct);

      var received = await streamTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(received).IsNotNull();
      await Assert.That(received!.Id).IsEqualTo(original.Id);
      await Assert.That(received.EventCode).IsEqualTo("tcp.verified");
   }

   [Test]
   [Timeout(10_000)]
   public async Task MqttV311ClientRoundTripSucceedsWithoutHmac(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-v3", MqttProtocolVersion.V311);
      var subscriber = await harness.ConnectClientAsync("sub-v3", MqttProtocolVersion.V311);

      var arrivedTcs = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            arrivedTcs.TrySetResult(record);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher);
      var original = MqttTestHarness.CreateRecord(eventCode: "v311.event");
      await sink.WriteAsync(original, ct);

      var received = await arrivedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(received.Id).IsEqualTo(original.Id);
      await Assert.That(received.EventCode).IsEqualTo("v311.event");
   }
}
