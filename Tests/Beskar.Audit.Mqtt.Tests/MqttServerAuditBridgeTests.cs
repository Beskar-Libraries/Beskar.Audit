using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Server;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class MqttServerAuditBridgeTests
{
   [Test]
   [Timeout(10_000)]
   public async Task WiretapModeIngestsAtBrokerAndFansOutToSubscribersAndIgnoresOtherTopics(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         ConsumeMatchedMessages = false
      });

      var publisher = await harness.ConnectClientAsync("srv-pub");
      var subscriber = await harness.ConnectClientAsync("srv-sub");

      var auditSubTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
      var chatSubTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var auditSub = await subscriber.SubscribeTopicAsync(
         "beskar/audit/#",
         (ctx, _) =>
         {
            auditSubTcs.TrySetResult(ctx.Message.Topic);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      await using var chatSub = await subscriber.SubscribeTopicAsync(
         "chat/#",
         (ctx, _) =>
         {
            chatSubTcs.TrySetResult(ctx.Message.Topic);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("chat/general")
            .WithPayload("hello")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "srv.one", sequence: 1),
            MqttTestHarness.CreateRecord(eventCode: "srv.two", sequence: 2)
         ],
         ct);

      var chatTopic = await chatSubTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
      var auditTopic = await auditSubTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(chatTopic).IsEqualTo("chat/general");
      await Assert.That(auditTopic).IsEqualTo("beskar/audit/batch");
      await Assert.That(bridge.TotalMessagesIntercepted).IsEqualTo(1);
      await Assert.That(bridge.TotalRecordsIngested).IsEqualTo(2);
      await Assert.That(serverStore.Count).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConsumeModeAbsorbsAuditMessagesWithoutFanOut(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         ConsumeMatchedMessages = true
      });

      var publisher = await harness.ConnectClientAsync("srv-consume-pub");
      var subscriber = await harness.ConnectClientAsync("srv-consume-sub");

      var subscriberReceivedAudit = false;
      var sentinelReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var subAll = await subscriber.SubscribeTopicAsync(
         "#",
         (ctx, _) =>
         {
            if (ctx.Message.Topic.StartsWith("beskar/audit/", StringComparison.Ordinal))
            {
               subscriberReceivedAudit = true;
            }
            else if (ctx.Message.Topic == "sentinel/done")
            {
               sentinelReceived.TrySetResult();
            }

            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "absorbed.event"), ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("sentinel/done")
            .WithPayload("ok")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await sentinelReceived.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(serverStore.Count).IsEqualTo(1);
      await Assert.That(subscriberReceivedAudit).IsFalse();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ServerBridgeBlocksForgedMalformedAndSinkFailedMessages(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "broker-hmac-secret";
      var rejections = new List<MqttAuditMessageRejectedEvent>();
      var sinkErrors = new List<Exception>();

      using var bridge = harness.Server.AddAuditIngestion(
         new FailingAuditSink("DB offline"),
         new MqttServerAuditOptions
         {
            HmacSecret = secret,
            BlockInvalidMessages = true,
            BlockOnSinkError = true,
            OnRejectedMessage = ev => rejections.Add(ev),
            OnSinkError = ex => sinkErrors.Add(ex)
         });

      var publisher = await harness.ConnectClientAsync("srv-sec-pub");

      var unsignedResult = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/security/unsigned")
            .WithPayload(AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord()))
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      var badSigResult = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/security/bad-sig")
            .WithPayload(AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord()))
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, "sha256=" + new string('f', 64))
            .Build(),
         ct);

      var malformedPayload = "{corrupt"u8.ToArray();
      var malformedSig = AuditMqttSignature.ComputeSignature(
         "beskar/audit/guild/g-42/security/corrupt",
         malformedPayload,
         Encoding.UTF8.GetBytes(secret));

      var malformedResult = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/security/corrupt")
            .WithPayload(malformedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, malformedSig)
            .Build(),
         ct);

      using var validSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         ThrowOnPublishFailure = true
      });

      await Assert.That(unsignedResult.Failed).IsFalse();
      await Assert.That(unsignedResult.Success.ReasonCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(badSigResult.Success.ReasonCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(malformedResult.Success.ReasonCode).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(async () => await validSink.WriteAsync(MqttTestHarness.CreateRecord(), ct)).Throws<InvalidOperationException>();

      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(3);
      await Assert.That(bridge.TotalDecodeErrors).IsEqualTo(1);
      await Assert.That(bridge.TotalSinkErrors).IsEqualTo(1);
      await Assert.That(rejections.Count).IsEqualTo(3);
      await Assert.That(sinkErrors.Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ServerBridgeCallbackFilterAndDisposeUnhook(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var received = new List<(AuditRecord Record, MqttAuditReceiveMetadata Meta)>();

      var bridge = harness.Server.AddAuditIngestion(
         (record, meta, _) =>
         {
            received.Add((record, meta));
            return ValueTask.CompletedTask;
         },
         new MqttServerAuditOptions
         {
            Filter = r => r.Severity >= AuditSeverity.Warning
         });

      var publisher = await harness.ConnectClientAsync("srv-cb-pub");
      using var sink = new MqttAuditSink(publisher);

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "skip.info", severity: AuditSeverity.Info), ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "keep.warn", severity: AuditSeverity.Warning), ct);

      bridge.Dispose();

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "after.dispose", severity: AuditSeverity.Critical), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].Record.EventCode).IsEqualTo("keep.warn");
      await Assert.That(received[0].Meta.ClientId).IsEqualTo("srv-cb-pub");
   }
}
