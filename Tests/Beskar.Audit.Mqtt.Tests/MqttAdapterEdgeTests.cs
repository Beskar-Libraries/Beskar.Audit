using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Server;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class MqttAdapterEdgeTests
{
   [Test]
   public async Task WireCodecRejectsWrongTokenTypesNestedOpSmugglingAndTrailingGarbage()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":123}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\"}{\"code\":\"b\"}"u8, out _)).IsFalse();

      var smuggledParsed = AuditMqttWireCodec.TryDeserializeRecord(
         "{\"op\":{\"code\":\"spoofed\",\"sev\":5},\"code\":\"real\"}"u8,
         out var smuggled);

      await Assert.That(!smuggledParsed || smuggled!.EventCode == "real").IsTrue();
   }

   [Test]
   public async Task SignatureVerifyReturnsFalseForNonAscii71CharHeaderWithoutThrowing()
   {
      var header = "sha256=" + new string('é', 64);

      await Assert.That(AuditMqttSignature.VerifySignature("payload"u8, header, "secret")).IsFalse();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ServerBridgeBlocksPartialMalformedNdjsonBatchWhenBlockInvalidMessagesEnabled(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "broker-partial-batch-secret";
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         BlockInvalidMessages = true
      });

      var publisher = await harness.ConnectClientAsync("partial-batch-pub");
      var validLine = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "valid.first"));
      var corruptLine = "{corrupt"u8.ToArray();

      var payload = new byte[validLine.Length + 1 + corruptLine.Length];
      validLine.CopyTo(payload, 0);
      payload[validLine.Length] = (byte)'\n';
      corruptLine.CopyTo(payload, validLine.Length + 1);

      var sig = AuditMqttSignature.ComputeSignature("beskar/audit/batch", payload, Encoding.UTF8.GetBytes(secret));

      var pubResult = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/batch")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, sig)
            .Build(),
         ct);

      await Assert.That(pubResult.Failed).IsFalse();
      await Assert.That(pubResult.Success.ReasonCode).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(serverStore.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ServerBridgeBlocksWrongTypeJsonPayloadCleanly(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "broker-wrong-type-secret";
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         BlockInvalidMessages = true
      });

      var publisher = await harness.ConnectClientAsync("wrong-type-pub");
      var badTypePayload = "{\"code\":123}"u8.ToArray();
      var sig = AuditMqttSignature.ComputeSignature(
         "beskar/audit/guild/g-42/security/bad",
         badTypePayload,
         Encoding.UTF8.GetBytes(secret));

      var pubResult = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/security/bad")
            .WithPayload(badTypePayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, sig)
            .Build(),
         ct);

      await Assert.That(pubResult.Failed).IsFalse();
      await Assert.That(pubResult.Success.ReasonCode).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ScopedLiveStreamReceivesRecordsPublishedInSingleNdjsonBatchMode(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var producer = await harness.ConnectClientAsync("batch-stream-pub");
      var consumer = await harness.ConnectClientAsync("batch-stream-sub");

      await using var liveStream = new MqttAuditLiveStream(consumer);

      using var subCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      subCts.CancelAfter(TimeSpan.FromSeconds(2));

      var received = new List<AuditRecord>();
      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/guild/g-42/#", ct);

      var readerTask = Task.Run(async () =>
      {
         try
         {
            await foreach (var rec in liveStream.SubscribeAsync(
               scopeFilter: new AuditScopeKey("guild", "g-42"),
               ct: subCts.Token))
            {
               received.Add(rec);

               if (received.Count == 2)
               {
                  break;
               }
            }
         }
         catch (OperationCanceledException)
         {
         }
      }, ct);

      await subReady;

      using var sink = new MqttAuditSink(producer, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "batch.1", scopeType: "guild", scopeId: "g-42"),
            MqttTestHarness.CreateRecord(eventCode: "batch.2", scopeType: "guild", scopeId: "g-42")
         ],
         ct);

      await readerTask;

      await Assert.That(received.Count).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task DisposedMqttLiveStreamDoesNotAcceptZeroKeyForgedMessagesOnActiveSubscription(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "real-stream-hmac-secret";

      var attacker = await harness.ConnectClientAsync("zero-key-attacker");
      var consumer = await harness.ConnectClientAsync("zero-key-sub");

      var liveStream = new MqttAuditLiveStream(
         consumer,
         receiverOptions: new MqttAuditReceiverOptions { HmacSecret = secret });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      using var subCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      subCts.CancelAfter(TimeSpan.FromSeconds(2));

      var readerTask = Task.Run(async () =>
      {
         try
         {
            await foreach (var rec in liveStream.SubscribeAsync(ct: subCts.Token))
            {
               received.Add(rec);
               break;
            }
         }
         catch (OperationCanceledException)
         {
         }
      }, ct);

      await subReady;
      await liveStream.DisposeAsync();

      var forgedPayload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "forged.zero.key"));
      var zeroKey = new byte[Encoding.UTF8.GetByteCount(secret)];
      var zeroKeySig = AuditMqttSignature.ComputeSignature(forgedPayload, zeroKey);

      await attacker.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/security/forged")
            .WithPayload(forgedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, zeroKeySig)
            .Build(),
         ct);

      await readerTask;

      await Assert.That(received.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task TopicConventionDoesNotCollideDistinctScopeIdsOrOverlapBatchTopic(CancellationToken ct)
   {
      var convention = new AuditMqttTopicConvention();

      var slashRecord = MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "org/1");
      var underscoreRecord = MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "org_1");

      var slashTopic = convention.FormatTopic(slashRecord);
      var underscoreTopic = convention.FormatTopic(underscoreRecord);

      await Assert.That(slashTopic).IsNotEqualTo(underscoreTopic);

      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("batch-overlap-pub");
      var subscriber = await harness.ConnectClientAsync("batch-overlap-sub");

      var receivedBatchOnScopeTypeSub = false;
      var sentinel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var sub = await subscriber.SubscribeTopicAsync(
         convention.BuildScopeTypeFilter("batch"),
         (_, _) =>
         {
            receivedBatchOnScopeTypeSub = true;
            return ValueTask.CompletedTask;
         },
         ct: ct);

      await using var sentinelSub = await subscriber.SubscribeTopicAsync(
         "sentinel/done",
         (_, _) =>
         {
            sentinel.TrySetResult();
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "t-1", eventCode: "t.1"),
            MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "t-1", eventCode: "t.2")
         ],
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("sentinel/done")
            .WithPayload("ok")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await sentinel.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(receivedBatchOnScopeTypeSub).IsFalse();
   }

   [Test]
   [Timeout(10_000)]
   public async Task SingleRecordWriteBatchInSingleNdjsonModePublishesToBatchTopic(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("single-batch-pub");
      var subscriber = await harness.ConnectClientAsync("single-batch-sub");

      var topicTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var sub = await subscriber.SubscribeTopicAsync(
         "beskar/audit/#",
         (ctx, _) =>
         {
            topicTcs.TrySetResult(ctx.Message.Topic);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync([MqttTestHarness.CreateRecord(eventCode: "batch.single")], ct);

      var publishedTopic = await topicTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(publishedTopic).IsEqualTo(new AuditMqttTopicConvention().BatchTopic);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ServerBridgeRejectsSignedPayloadReplayedOnDifferentScopeTopic(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "topic-binding-hmac-secret";
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         BlockInvalidMessages = true
      });

      var publisher = await harness.ConnectClientAsync("topic-replay-pub");
      var subscriber = await harness.ConnectClientAsync("topic-replay-sub");

      var capturedPayload = new TaskCompletionSource<(byte[] Payload, string Signature)>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var wiretap = await subscriber.SubscribeTopicAsync(
         "beskar/audit/guild/g-99/#",
         (ctx, _) =>
         {
            if (AuditMqttSignature.TryGetUserPropertyValue(ctx.Message.UserProperties, "x-beskar-signature"u8, out var sig))
            {
               capturedPayload.TrySetResult((ctx.Message.Payload.ToArray(), Encoding.UTF8.GetString(sig.Span)));
            }

            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(scopeType: "guild", scopeId: "g-99"), ct);

      var (payload, signature) = await capturedPayload.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      var replayed = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/moderation/guild.member.banned")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, signature)
            .Build(),
         ct);

      await Assert.That(replayed.Failed).IsFalse();
      await Assert.That(replayed.Success.ReasonCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
   }
}
