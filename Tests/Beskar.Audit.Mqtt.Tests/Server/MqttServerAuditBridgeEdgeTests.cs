using System.Collections.Concurrent;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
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
using Beskar.Mqtt.Server;

namespace Beskar.Audit.Mqtt.Tests.Server;

public sealed class MqttServerAuditBridgeEdgeTests
{
   [Test]
   [Timeout(10_000)]
   public async Task BlockInvalidMessagesFalseAllowsUnsignedAndMalformedTrafficToSubscribers(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "bridge-nonblock-secret";
      var serverStore = new InMemoryAuditSink();
      var rejections = new ConcurrentQueue<MqttAuditMessageRejectedEvent>();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         BlockInvalidMessages = false,
         OnRejectedMessage = ev => rejections.Enqueue(ev)
      });

      var publisher = await harness.ConnectClientAsync("br-nb-pub");
      var subscriber = await harness.ConnectClientAsync("br-nb-sub");

      var receivedBySub = new ConcurrentQueue<string>();
      var twoDelivered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var sub = await subscriber.SubscribeTopicAsync(
         "beskar/audit/#",
         (ctx, _) =>
         {
            receivedBySub.Enqueue(ctx.Message.Topic);

            if (receivedBySub.Count == 2)
            {
               twoDelivered.TrySetResult();
            }

            return ValueTask.CompletedTask;
         },
         ct: ct);

      var validPayload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "unsigned.ev"));
      var malformedPayload = "{corrupt"u8.ToArray();
      const string malformedTopic = "beskar/audit/guild/g-1/sec/corrupt";
      var malformedSig = AuditMqttSignature.ComputeSignature(malformedTopic.AsSpan(), malformedPayload, Encoding.UTF8.GetBytes(secret));

      var unsignedAck = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/unsigned")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      var malformedAck = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(malformedTopic)
            .WithPayload(malformedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, malformedSig)
            .Build(),
         ct);

      await twoDelivered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(unsignedAck.Success.ReasonCode).IsEqualTo(PubAckReasonCode.Success);
      await Assert.That(malformedAck.Success.ReasonCode).IsEqualTo(PubAckReasonCode.Success);
      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(2);
      await Assert.That(rejections.Count).IsEqualTo(2);
      await Assert.That(serverStore.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task BlockOnSinkErrorFalseAllowsPublishSuccessAndFanOutWhenSinkThrows(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var sinkErrors = new ConcurrentQueue<Exception>();

      using var bridge = harness.Server.AddAuditIngestion(
         new FailingAuditSink("storage unavailable"),
         new MqttServerAuditOptions
         {
            BlockOnSinkError = false,
            OnSinkError = ex => sinkErrors.Enqueue(ex)
         });

      var publisher = await harness.ConnectClientAsync("br-sinkerr-pub");
      var subscriber = await harness.ConnectClientAsync("br-sinkerr-sub");

      var arrived = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var sub = await subscriber.SubscribeTopicAsync(
         "beskar/audit/#",
         (ctx, _) =>
         {
            arrived.TrySetResult(ctx.Message.Topic);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         ThrowOnPublishFailure = true
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "pass.despite.sink.err"), ct);

      var topic = await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(topic).Contains("pass.despite.sink.err");
      await Assert.That(bridge.TotalSinkErrors).IsEqualTo(1);
      await Assert.That(sinkErrors.Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task CustomTopicFiltersInterceptOnlyMatchingTopics(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var serverStore = new InMemoryAuditSink();

      var options = new MqttServerAuditOptions();
      options.TopicFilters.Add("beskar/audit/guild/g-alpha/#");
      options.TopicFilters.Add("beskar/audit/tenant/t-beta/#");

      using var bridge = harness.Server.AddAuditIngestion(serverStore, options);

      var publisher = await harness.ConnectClientAsync("br-custom-flt-pub");
      using var sink = new MqttAuditSink(publisher);

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "match.alpha", scopeType: "guild", scopeId: "g-alpha"), ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "skip.gamma", scopeType: "guild", scopeId: "g-gamma"), ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "match.beta", scopeType: "tenant", scopeId: "t-beta"), ct);

      await Assert.That(bridge.TotalMessagesIntercepted).IsEqualTo(2);
      await Assert.That(bridge.TotalRecordsIngested).IsEqualTo(2);
      await Assert.That(serverStore.Count).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task CustomSignatureHeaderNameValidatesBrokerInterceptedMessages(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "bridge-chdr-secret";
      const string customHeader = "x-broker-hmac";
      var serverStore = new InMemoryAuditSink();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         SignatureHeaderName = customHeader,
         BlockInvalidMessages = true
      });

      var publisher = await harness.ConnectClientAsync("br-chdr-pub");

      using var wrongHeaderSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         ThrowOnPublishFailure = false
      });

      using var matchingHeaderSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         SignatureHeaderName = customHeader,
         ThrowOnPublishFailure = true
      });

      await wrongHeaderSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "wrong.hdr"), ct);
      await matchingHeaderSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "right.hdr"), ct);

      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(bridge.TotalRecordsIngested).IsEqualTo(1);
      await Assert.That(serverStore.Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task PreBlockedPublishContextIsSkippedByBridge(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var serverStore = new InMemoryAuditSink();

      using var earlierBlocker = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         ctx.Block((byte)PubAckReasonCode.NotAuthorized);
      });

      using var bridge = harness.Server.AddAuditIngestion(serverStore);

      var publisher = await harness.ConnectClientAsync("br-preblock-pub");
      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         ThrowOnPublishFailure = false
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "preblocked.ev"), ct);

      await Assert.That(bridge.TotalMessagesIntercepted).IsEqualTo(0);
      await Assert.That(bridge.TotalRecordsIngested).IsEqualTo(0);
      await Assert.That(serverStore.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task NdjsonBatchDeliveredToRecordHandlerCallbackReportsBatchSize(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var deliveries = new List<(AuditRecord Record, MqttAuditReceiveMetadata Meta)>();

      using var bridge = harness.Server.AddAuditIngestion((record, meta, _) =>
      {
         deliveries.Add((record, meta));
         return ValueTask.CompletedTask;
      });

      var publisher = await harness.ConnectClientAsync("br-batch-cb-pub");
      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "cb.batch.1", sequence: 1),
            MqttTestHarness.CreateRecord(eventCode: "cb.batch.2", sequence: 2),
            MqttTestHarness.CreateRecord(eventCode: "cb.batch.3", sequence: 3)
         ],
         ct);

      await Assert.That(deliveries.Count).IsEqualTo(3);
      await Assert.That(deliveries.All(static d => d.Meta.BatchSize == 3)).IsTrue();
      await Assert.That(deliveries.All(static d => d.Meta.ContentType == AuditMqttHeaderNames.NdjsonContentType)).IsTrue();
      await Assert.That(deliveries.All(static d => d.Meta.ClientId == "br-batch-cb-pub")).IsTrue();
      await Assert.That(bridge.TotalMessagesIntercepted).IsEqualTo(1);
      await Assert.That(bridge.TotalRecordsIngested).IsEqualTo(3);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ThrowingOnRejectedMessageAndOnSinkErrorCallbacksDoNotBypassBlocking(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();

      using var bridge = harness.Server.AddAuditIngestion(
         new FailingAuditSink("sink err"),
         new MqttServerAuditOptions
         {
            BlockInvalidMessages = true,
            BlockOnSinkError = true,
            OnRejectedMessage = _ => throw new InvalidOperationException("reject cb boom"),
            OnSinkError = _ => throw new InvalidOperationException("sink cb boom")
         });

      var publisher = await harness.ConnectClientAsync("br-throwcb-pub");

      var malformedAck = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/bad")
            .WithPayload("{bad")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      var validAck = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/good")
            .WithPayload(AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "good")))
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await Assert.That(malformedAck.Success.ReasonCode).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(validAck.Success.ReasonCode).IsEqualTo(PubAckReasonCode.UnspecifiedError);
      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(bridge.TotalSinkErrors).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task RejectsDuplicateAndMixedCaseSignatureHeadersEndToEnd(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "br-dup-sig-secret";
      var serverStore = new InMemoryAuditSink();
      var rejections = new List<MqttAuditMessageRejectedEvent>();

      using var bridge = harness.Server.AddAuditIngestion(serverStore, new MqttServerAuditOptions
      {
         HmacSecret = secret,
         BlockInvalidMessages = true,
         OnRejectedMessage = ev => rejections.Add(ev)
      });

      var publisher = await harness.ConnectClientAsync("br-dup-pub");
      var keyBytes = Encoding.UTF8.GetBytes(secret);
      const string topic1 = "beskar/audit/guild/g-1/sec/dup1";
      const string topic2 = "beskar/audit/guild/g-1/sec/dup2";
      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "dup.ev"));
      var sig1 = AuditMqttSignature.ComputeSignature(topic1.AsSpan(), payload, keyBytes);
      var sig2 = AuditMqttSignature.ComputeSignature(topic2.AsSpan(), payload, keyBytes);

      var dupExact = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(topic1)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", sig1)
            .WithUserProperty("x-beskar-signature", sig1)
            .Build(),
         ct);

      var dupMixed = await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(topic2)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", sig2)
            .WithUserProperty("X-Beskar-Signature", sig2)
            .Build(),
         ct);

      await Assert.That(dupExact.Success.ReasonCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(dupMixed.Success.ReasonCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(bridge.TotalRejectedMessages).IsEqualTo(2);
      await Assert.That(rejections.All(static r => r.Reason == MqttAuditRejectReason.MissingSignature)).IsTrue();
      await Assert.That(serverStore.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorAndExtensionsGuardNullArgumentsAndDisposeIsIdempotent(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var sink = new InMemoryAuditSink();
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> handler = static (_, _, _) => ValueTask.CompletedTask;
      MqttServer nullServer = null!;

      await Assert.That(() => new MqttServerAuditBridge(null!, sink)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttServerAuditBridge(harness.Server, (IAuditSink)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttServerAuditBridge(null!, handler)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttServerAuditBridge(harness.Server, (Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttServerAuditBridge(harness.Server, sink, new MqttServerAuditOptions { TopicConvention = null! })).Throws<ArgumentException>();
      await Assert.That(() => nullServer.AddAuditIngestion(sink)).Throws<ArgumentNullException>();
      await Assert.That(() => nullServer.AddAuditIngestion(handler)).Throws<ArgumentNullException>();
      await Assert.That(() => harness.Server.AddAuditIngestion((IAuditSink)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => harness.Server.AddAuditIngestion((Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>)null!)).Throws<ArgumentNullException>();

      var bridge = harness.Server.AddAuditIngestion(sink);
      bridge.Dispose();
      bridge.Dispose();
   }
}
