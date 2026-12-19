using System.Collections.Concurrent;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Tests.Receivers;

public sealed class MqttAuditLiveStreamTests
{
   [Test]
   [Timeout(10_000)]
   public async Task OutboundChannelOverflowDropsOldestAndFlushCompletesDeterministically(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("live-overflow-pub");

      var firstArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var interceptedCodes = new ConcurrentQueue<string>();
      var gateFlag = 0;

      using var intercept = harness.Server.Events.OnPublishIntercept.Add(async (ctx, token) =>
      {
         if (AuditMqttWireCodec.TryDeserializeRecord(ctx.PublishMessage.Payload.Span, out var rec) && rec is not null)
         {
            interceptedCodes.Enqueue(rec.EventCode);
         }

         if (Interlocked.CompareExchange(ref gateFlag, 1, 0) == 0)
         {
            firstArrived.TrySetResult();
            await releaseFirst.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
         }
      });

      await using var liveStream = new MqttAuditLiveStream(pubClient, outboundBufferCapacity: 2);

      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "overflow.1", sequence: 1));
      await firstArrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "overflow.2", sequence: 2));
      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "overflow.3", sequence: 3));
      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "overflow.4", sequence: 4));
      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "overflow.5", sequence: 5));

      await Assert.That(liveStream.DroppedPublishCount).IsEqualTo(2);

      releaseFirst.TrySetResult();
      await liveStream.FlushAsync(ct);

      var delivered = interceptedCodes.ToArray();

      await Assert.That(delivered.Length).IsEqualTo(3);
      await Assert.That(delivered[0]).IsEqualTo("overflow.1");
      await Assert.That(delivered[1]).IsEqualTo("overflow.4");
      await Assert.That(delivered[2]).IsEqualTo("overflow.5");
   }

   [Test]
   [Timeout(10_000)]
   public async Task UnscopedSubscribeAsyncReceivesAllScopesAndAppliesMinSeverity(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("live-unscoped-pub");
      var subClient = await harness.ConnectClientAsync("live-unscoped-sub");

      await using var pubStream = new MqttAuditLiveStream(pubClient);
      await using var subStream = new MqttAuditLiveStream(subClient);

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subStream.SubscribeAsync(
            scopeFilter: null,
            minSeverity: AuditSeverity.Warning,
            ct: ct))
         {
            received.Add(record);

            if (received.Count == 3)
            {
               break;
            }
         }
      }, ct);

      await subReady;

      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "skip.info", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1"));
      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "keep.guild", severity: AuditSeverity.Warning, scopeType: "guild", scopeId: "g-1"));
      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "keep.tenant", severity: AuditSeverity.Security, scopeType: "tenant", scopeId: "t-9"));
      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "keep.global", severity: AuditSeverity.Critical, scopeType: null, scopeId: null));

      await pubStream.FlushAsync(ct);
      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(3);
      await Assert.That(received[0].EventCode).IsEqualTo("keep.guild");
      await Assert.That(received[1].EventCode).IsEqualTo("keep.tenant");
      await Assert.That(received[2].EventCode).IsEqualTo("keep.global");
   }

   [Test]
   [Timeout(10_000)]
   public async Task GlobalScopeSubscribeAsyncDeliversOnlyGlobalRecords(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("live-global-pub");
      var subClient = await harness.ConnectClientAsync("live-global-sub");

      await using var pubStream = new MqttAuditLiveStream(pubClient);
      await using var subStream = new MqttAuditLiveStream(subClient);

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subStream.SubscribeAsync(
            scopeFilter: AuditScopeKey.Global,
            ct: ct))
         {
            received.Add(record);

            if (received.Count == 1)
            {
               break;
            }
         }
      }, ct);

      await subReady;

      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "scoped.ignored", scopeType: "guild", scopeId: "g-1"));
      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "global.accepted", scopeType: null, scopeId: null));

      await pubStream.FlushAsync(ct);
      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("global.accepted");
      await Assert.That(received[0].ScopeKey.IsGlobal).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task UnscopedSubscribeAsyncFiresOnRejectedMessageForAllThreeRejectReasons(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "live-reject-all-three";

      var publisher = await harness.ConnectClientAsync("live-rej-pub");
      var subscriber = await harness.ConnectClientAsync("live-rej-sub");

      var rejected = new ConcurrentQueue<MqttAuditMessageRejectedEvent>();
      var allRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var liveStream = new MqttAuditLiveStream(
         subscriber,
         receiverOptions: new MqttAuditReceiverOptions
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
         });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in liveStream.SubscribeAsync(scopeFilter: null, ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      var validPayload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "valid.tail"));
      var malformedPayload = "{corrupt"u8.ToArray();
      const string malformedTopic = "beskar/audit/guild/g-42/sec/corrupt";
      var malformedSig = AuditMqttSignature.ComputeSignature(malformedTopic.AsSpan(), malformedPayload, Encoding.UTF8.GetBytes(secret));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/unsigned")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/badsig")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, "sha256=" + new string('0', 64))
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(malformedTopic)
            .WithPayload(malformedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, malformedSig)
            .Build(),
         ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "valid.tail"), ct);

      await allRejected.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      var reasons = rejected.Select(static r => r.Reason).ToArray();

      await Assert.That(reasons).Contains(MqttAuditRejectReason.MissingSignature);
      await Assert.That(reasons).Contains(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(reasons).Contains(MqttAuditRejectReason.MalformedPayload);
      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("valid.tail");
   }

   [Test]
   [Timeout(10_000)]
   public async Task LiveStreamRejectsDuplicateSignatureHeadersEndToEnd(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "live-dup-header-secret";

      var publisher = await harness.ConnectClientAsync("live-dup-pub");
      var subscriber = await harness.ConnectClientAsync("live-dup-sub");

      var rejectedTcs = new TaskCompletionSource<MqttAuditMessageRejectedEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var liveStream = new MqttAuditLiveStream(
         subscriber,
         receiverOptions: new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            OnRejectedMessage = ev => rejectedTcs.TrySetResult(ev)
         });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in liveStream.SubscribeAsync(ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      const string dupTopic = "beskar/audit/guild/g-42/sec/dup";
      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "dup.forged"));
      var sig = AuditMqttSignature.ComputeSignature(dupTopic.AsSpan(), payload, Encoding.UTF8.GetBytes(secret));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(dupTopic)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", sig)
            .WithUserProperty("X-Beskar-Signature", sig)
            .Build(),
         ct);

      var rejectedEvent = await rejectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "after.dup"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(rejectedEvent.Reason).IsEqualTo(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("after.dup");
   }

   [Test]
   [Timeout(10_000)]
   public async Task LiveStreamRejectsCrossTopicReplayedSignedPayloadEndToEnd(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "live-replay-secret";

      var publisher = await harness.ConnectClientAsync("live-replay-pub");
      var subscriber = await harness.ConnectClientAsync("live-replay-sub");

      var rejectedTcs = new TaskCompletionSource<MqttAuditMessageRejectedEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var liveStream = new MqttAuditLiveStream(
         subscriber,
         receiverOptions: new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            OnRejectedMessage = ev => rejectedTcs.TrySetResult(ev)
         });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/guild/g-42/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in liveStream.SubscribeAsync(
            scopeFilter: new AuditScopeKey("guild", "g-42"),
            ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "replayed.ev", scopeId: "g-42"));
      var sigForOtherTopic = AuditMqttSignature.ComputeSignature(
         "beskar/audit/guild/g-99/moderation/replayed.ev".AsSpan(),
         payload,
         Encoding.UTF8.GetBytes(secret));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/moderation/replayed.ev")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, sigForOtherTopic)
            .Build(),
         ct);

      var rejectedEvent = await rejectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "legit.ev", scopeId: "g-42"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(rejectedEvent.Reason).IsEqualTo(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("legit.ev");
   }

   [Test]
   [Timeout(10_000)]
   public async Task BrokerPublishFailureInPublishLoopCompletesFlushWithoutDeadlock(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("live-fail-pub");

      var publishErrors = new ConcurrentQueue<string>();
      var blockFirst = 1;

      using var blocker = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         if (Interlocked.Exchange(ref blockFirst, 0) == 1)
         {
            ctx.Block((byte)PubAckReasonCode.UnspecifiedError);
         }
      });

      await using var liveStream = new MqttAuditLiveStream(
         pubClient,
         sinkOptions: new MqttAuditSinkOptions
         {
            ThrowOnPublishFailure = true,
            OnPublishError = (topic, _) => publishErrors.Enqueue(topic)
         });

      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "blocked.first"));
      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "accepted.second"));

      await liveStream.FlushAsync(ct);

      await Assert.That(publishErrors.Count).IsEqualTo(1);
      await Assert.That(publishErrors.TryPeek(out var failedTopic)).IsTrue();
      await Assert.That(failedTopic).Contains("blocked.first");
   }

   [Test]
   [Timeout(10_000)]
   public async Task PublishAndSubscribeAfterDisposeAsyncAreSafeNoOpsAndDisposeIsIdempotent(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("live-disp");

      var liveStream = new MqttAuditLiveStream(client);
      await liveStream.DisposeAsync();
      await liveStream.DisposeAsync();

      liveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "after.dispose"));
      await liveStream.FlushAsync(ct);

      var items = new List<AuditRecord>();

      await foreach (var record in liveStream.SubscribeAsync(ct: ct))
      {
         items.Add(record);
      }

      await Assert.That(items.Count).IsEqualTo(0);
      await Assert.That(liveStream.DroppedPublishCount).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ReceiverFilterAndCustomSignatureHeaderWorkEndToEndOnLiveStream(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "live-custom-hdr-secret";
      const string customHeader = "x-custom-audit-sig";

      var pubClient = await harness.ConnectClientAsync("live-flt-pub");
      var subClient = await harness.ConnectClientAsync("live-flt-sub");

      await using var pubStream = new MqttAuditLiveStream(
         pubClient,
         sinkOptions: new MqttAuditSinkOptions
         {
            HmacSecret = secret,
            SignatureHeaderName = customHeader
         });

      await using var subStream = new MqttAuditLiveStream(
         subClient,
         receiverOptions: new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            SignatureHeaderName = customHeader,
            Filter = static r => r.Category == "billing"
         });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in subStream.SubscribeAsync(ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "skip.mod", category: "moderation"));
      pubStream.Publish(MqttTestHarness.CreateRecord(eventCode: "keep.bill", category: "billing"));

      await pubStream.FlushAsync(ct);
      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("keep.bill");
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorAndPublishGuardNullArguments(CancellationToken ct)
   {
      await Assert.That(() => new MqttAuditLiveStream(null!)).Throws<ArgumentNullException>();

      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("live-null-guard");

      await using var liveStream = new MqttAuditLiveStream(client);

      await Assert.That(() => liveStream.Publish(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorRejectsNullReceiverTopicConvention(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("live-null-conv");

      await Assert.That(() => new MqttAuditLiveStream(
         client,
         receiverOptions: new MqttAuditReceiverOptions { TopicConvention = null! })).Throws<ArgumentException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAsyncIsolatesThrowingOnRejectedMessageCallback(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("live-throwcb-pub");
      var subscriber = await harness.ConnectClientAsync("live-throwcb-sub");

      var rejectedObserved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var liveStream = new MqttAuditLiveStream(
         subscriber,
         receiverOptions: new MqttAuditReceiverOptions
         {
            OnRejectedMessage = _ =>
            {
               rejectedObserved.TrySetResult();
               throw new InvalidOperationException("callback failed");
            }
         });

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in liveStream.SubscribeAsync(ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/sec/malformed")
            .WithPayload("{corrupt")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await rejectedObserved.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "after.callback.throw"), ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("after.callback.throw");
   }
}
