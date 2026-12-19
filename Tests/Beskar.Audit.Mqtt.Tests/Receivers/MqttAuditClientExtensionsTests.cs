using System.Collections.Concurrent;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Tests.Receivers;

public sealed class MqttAuditClientExtensionsTests
{
   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncScopedPathReceivesSingleAndBatchedRecordsForTargetScopeOnly(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("ext-scoped-pub");
      var subscriber = await harness.ConnectClientAsync("ext-scoped-sub");

      var batchSubReady = harness.WaitForSubscriptionAsync("beskar/audit/batch", ct);
      var scopeSubReady = harness.WaitForSubscriptionAsync("beskar/audit/guild/g-42/#", ct);

      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subscriber.SubscribeAuditStreamAsync(
            topicFilter: null,
            options: null,
            scopeFilter: new AuditScopeKey("guild", "g-42"),
            minSeverity: AuditSeverity.Warning,
            ct: ct))
         {
            received.Add(record);

            if (received.Count == 2)
            {
               break;
            }
         }
      }, ct);

      await Task.WhenAll(batchSubReady, scopeSubReady);

      using var singleSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.PerRecord
      });

      using var batchSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await singleSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "other.scope", severity: AuditSeverity.Critical, scopeId: "g-99"), ct);
      await singleSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "low.sev", severity: AuditSeverity.Info, scopeId: "g-42"), ct);
      await singleSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "scoped.single", severity: AuditSeverity.Warning, scopeId: "g-42"), ct);

      await batchSink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "batch.other", severity: AuditSeverity.Security, scopeId: "g-77"),
            MqttTestHarness.CreateRecord(eventCode: "scoped.batch", severity: AuditSeverity.Security, scopeId: "g-42")
         ],
         ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(2);
      await Assert.That(received[0].EventCode).IsEqualTo("scoped.single");
      await Assert.That(received[1].EventCode).IsEqualTo("scoped.batch");
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncFiresOnRejectedMessageForAllThreeRejectReasons(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "ext-reject-secret";

      var publisher = await harness.ConnectClientAsync("ext-rej-pub");
      var subscriber = await harness.ConnectClientAsync("ext-rej-sub");

      var rejected = new ConcurrentQueue<MqttAuditMessageRejectedEvent>();
      var allRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var options = new MqttAuditReceiverOptions
      {
         HmacSecret = secret,
         OnRejectedMessage = ev =>
         {
            rejected.Enqueue(ev);

            if (rejected.Count >= 3)
            {
               allRejected.TrySetResult();
            }
         }
      };

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subscriber.SubscribeAuditStreamAsync(options: options, ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      var keyBytes = Encoding.UTF8.GetBytes(secret);
      var validPayload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "ignored"));
      var malformedPayload = "{broken"u8.ToArray();
      const string malformedTopic = "beskar/audit/guild/g-42/sec/broken";

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/unsigned")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/forged")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, "sha256=" + new string('e', 64))
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(malformedTopic)
            .WithPayload(malformedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(
               AuditMqttHeaderNames.DefaultSignatureHeader,
               AuditMqttSignature.ComputeSignature(malformedTopic.AsSpan(), malformedPayload, keyBytes))
            .Build(),
         ct);

      await allRejected.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "final.good"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      var reasons = rejected.Select(static r => r.Reason).ToArray();

      await Assert.That(reasons).Contains(MqttAuditRejectReason.MissingSignature);
      await Assert.That(reasons).Contains(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(reasons).Contains(MqttAuditRejectReason.MalformedPayload);
      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("final.good");
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncRejectsCrossTopicReplayedAndDuplicateSignatures(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "ext-replay-dup-secret";

      var publisher = await harness.ConnectClientAsync("ext-rdup-pub");
      var subscriber = await harness.ConnectClientAsync("ext-rdup-sub");

      var rejected = new ConcurrentQueue<MqttAuditMessageRejectedEvent>();
      var twoRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var options = new MqttAuditReceiverOptions
      {
         HmacSecret = secret,
         OnRejectedMessage = ev =>
         {
            rejected.Enqueue(ev);

            if (rejected.Count >= 2)
            {
               twoRejected.TrySetResult();
            }
         }
      };

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subscriber.SubscribeAuditStreamAsync(options: options, ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      var keyBytes = Encoding.UTF8.GetBytes(secret);
      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "attack.ev"));
      var wrongTopicSig = AuditMqttSignature.ComputeSignature("beskar/audit/guild/g-other/sec/attack.ev".AsSpan(), payload, keyBytes);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/attack.ev")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, wrongTopicSig)
            .Build(),
         ct);

      const string dupTopic = "beskar/audit/guild/g-42/sec/dup.ev";
      var dupSig = AuditMqttSignature.ComputeSignature(dupTopic.AsSpan(), payload, keyBytes);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(dupTopic)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", dupSig)
            .WithUserProperty("X-Beskar-Signature", dupSig)
            .Build(),
         ct);

      await twoRejected.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "real.good"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      var reasons = rejected.Select(static r => r.Reason).ToArray();

      await Assert.That(reasons).Contains(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(reasons).Contains(MqttAuditRejectReason.MissingSignature);
      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("real.good");
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncAutoUnsubscribesOnEarlyBreak(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("ext-unsub-pub");
      var subscriber = await harness.ConnectClientAsync("ext-unsub-sub");

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var unsubscribed = harness.WaitForUnsubscriptionAsync("beskar/audit/#", ct);

      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subscriber.SubscribeAuditStreamAsync(ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "break.after.one"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
      await unsubscribed;

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("break.after.one");
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncScopedPathAutoUnsubscribesBothTopicsOnEarlyBreak(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("ext-sunsub-pub");
      var subscriber = await harness.ConnectClientAsync("ext-sunsub-sub");

      var batchSub = harness.WaitForSubscriptionAsync("beskar/audit/batch", ct);
      var scopeSub = harness.WaitForSubscriptionAsync("beskar/audit/guild/g-42/#", ct);
      var batchUnsub = harness.WaitForUnsubscriptionAsync("beskar/audit/batch", ct);
      var scopeUnsub = harness.WaitForUnsubscriptionAsync("beskar/audit/guild/g-42/#", ct);

      var readerTask = Task.Run(async () =>
      {
         await foreach (var _ in subscriber.SubscribeAuditStreamAsync(
            topicFilter: null,
            scopeFilter: new AuditScopeKey("guild", "g-42"),
            ct: ct))
         {
            break;
         }
      }, ct);

      await Task.WhenAll(batchSub, scopeSub);

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "scoped.break", scopeId: "g-42"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
      await Task.WhenAll(batchUnsub, scopeUnsub);
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamAsyncAppliesReceiverFilterPredicate(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("ext-flt-pub");
      var subscriber = await harness.ConnectClientAsync("ext-flt-sub");

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         var options = new MqttAuditReceiverOptions
         {
            Filter = static r => r.ActorId == "u-wanted"
         };

         await foreach (var record in subscriber.SubscribeAuditStreamAsync(options: options, ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "skip.actor", actorId: "u-other"), ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "keep.actor", actorId: "u-wanted"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("keep.actor");
   }

   [Test]
   [Timeout(10_000)]
   public async Task ExtensionMethodsGuardNullClientSinkAndHandler(CancellationToken ct)
   {
      IMqttClient nullClient = null!;
      var sink = new InMemoryAuditSink();
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> handler = static (_, _, _) => ValueTask.CompletedTask;

      await Assert.That(async () =>
      {
         await foreach (var _ in nullClient.SubscribeAuditStreamAsync(ct: ct))
         {
         }
      }).Throws<ArgumentNullException>();

      await Assert.That(async () => await nullClient.StartAuditReceiverAsync(sink, ct: ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await nullClient.StartAuditReceiverAsync(handler, ct: ct)).Throws<ArgumentNullException>();

      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("ext-guard-client");

      await Assert.That(async () => await client.StartAuditReceiverAsync((IAuditSink)null!, ct: ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await client.StartAuditReceiverAsync((Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>)null!, ct: ct)).Throws<ArgumentNullException>();
   }
}
