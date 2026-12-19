using System.Collections.Concurrent;
using System.Globalization;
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
using Beskar.Audit.Mqtt.Tests.Helpers;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Tests.Receivers;

public sealed class MqttAuditClientReceiverTests
{
   [Test]
   [Timeout(10_000)]
   public async Task ReconnectAutomaticallyResubscribesAndResumesDelivery(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("rec-reconn-pub");
      var subscriber = await harness.ConnectClientAsync("rec-reconn-sub");

      var firstReceived = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
      var secondReceived = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
      var secondFinished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            if (record.EventCode == "before.disconnect")
            {
               firstReceived.TrySetResult(record);
            }
            else if (record.EventCode == "after.reconnect")
            {
               secondReceived.TrySetResult(record);
            }

            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var completionObserver = subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (ctx.Message.Topic.EndsWith("/after.reconnect", StringComparison.Ordinal))
         {
            secondFinished.TrySetResult();
         }

         return ValueTask.CompletedTask;
      });

      using var sink = new MqttAuditSink(publisher);

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "before.disconnect", sequence: 1), ct);
      var first = await firstReceived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      var resubscribed = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      await harness.ReconnectClientAsync(subscriber, "rec-reconn-sub");
      await resubscribed;

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "after.reconnect", sequence: 2), ct);
      var second = await secondReceived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      await secondFinished.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(first.EventCode).IsEqualTo("before.disconnect");
      await Assert.That(second.EventCode).IsEqualTo("after.reconnect");
      await Assert.That(receiver.TotalRecordsIngested).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task StopAsyncThenStartAsyncRestartResumesDelivery(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("rec-restart-pub");
      var subscriber = await harness.ConnectClientAsync("rec-restart-sub");

      var beforeStop = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
      var afterRestart = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = new MqttAuditClientReceiver(
         subscriber,
         (record, _, _) =>
         {
            if (record.EventCode == "phase.1")
            {
               beforeStop.TrySetResult(record.EventCode);
            }
            else if (record.EventCode == "phase.3")
            {
               afterRestart.TrySetResult(record.EventCode);
            }

            return ValueTask.CompletedTask;
         });

      using var sink = new MqttAuditSink(publisher);

      await receiver.StartAsync(ct);
      await Assert.That(receiver.IsRunning).IsTrue();

      var phase1Finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      using (subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (ctx.Message.Topic.EndsWith("/phase.1", StringComparison.Ordinal))
         {
            phase1Finished.TrySetResult();
         }

         return ValueTask.CompletedTask;
      }))
      {
         await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "phase.1", sequence: 1), ct);
         await beforeStop.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
         await phase1Finished.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      }

      await receiver.StopAsync();
      await Assert.That(receiver.IsRunning).IsFalse();

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "phase.2.missed", sequence: 2), ct);

      await receiver.StartAsync(ct);
      await Assert.That(receiver.IsRunning).IsTrue();

      var phase3Finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      using (subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (ctx.Message.Topic.EndsWith("/phase.3", StringComparison.Ordinal))
         {
            phase3Finished.TrySetResult();
         }

         return ValueTask.CompletedTask;
      }))
      {
         await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "phase.3", sequence: 3), ct);
         await afterRestart.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
         await phase3Finished.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      }

      await Assert.That(receiver.TotalRecordsIngested).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task StartAsyncAfterDisposeAsyncThrowsObjectDisposedExceptionAndDisposeIsIdempotent(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var subscriber = await harness.ConnectClientAsync("rec-disposed");

      var receiver = new MqttAuditClientReceiver(subscriber, new InMemoryAuditSink());
      await receiver.StopAsync();
      await receiver.DisposeAsync();
      await receiver.DisposeAsync();

      await Assert.That(receiver.IsRunning).IsFalse();
      await Assert.That(async () => await receiver.StartAsync(ct)).Throws<ObjectDisposedException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentStopDuringStartDisposesStaleSubscriptionViaStateGeneration(CancellationToken ct)
   {
      var subscribeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseSubscribe = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var acquiredToken = new TrackedAsyncDisposable("stale-stop");

      var fakeClient = new ControlledSubscriptionMqttClient(async (_, _, _, token) =>
      {
         subscribeEntered.TrySetResult();
         await releaseSubscribe.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
         return acquiredToken;
      });

      await using var receiver = new MqttAuditClientReceiver(fakeClient, new InMemoryAuditSink());

      var startTask = receiver.StartAsync(ct).AsTask();
      await subscribeEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await receiver.StopAsync();
      releaseSubscribe.TrySetResult();
      await startTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(receiver.IsRunning).IsFalse();
      await Assert.That(acquiredToken.IsDisposed).IsTrue();
      await Assert.That(acquiredToken.DisposeCount).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentDisposeDuringStartDisposesStaleSubscriptionViaStateGeneration(CancellationToken ct)
   {
      var subscribeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseSubscribe = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var acquiredToken = new TrackedAsyncDisposable("stale-dispose");

      var fakeClient = new ControlledSubscriptionMqttClient(async (_, _, _, token) =>
      {
         subscribeEntered.TrySetResult();
         await releaseSubscribe.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
         return acquiredToken;
      });

      var receiver = new MqttAuditClientReceiver(fakeClient, new InMemoryAuditSink());

      var startTask = receiver.StartAsync(ct).AsTask();
      await subscribeEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await receiver.DisposeAsync();
      releaseSubscribe.TrySetResult();
      await startTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(receiver.IsRunning).IsFalse();
      await Assert.That(acquiredToken.IsDisposed).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentStopAndRestartDuringStartDisposesOnlyFirstGenerationToken(CancellationToken ct)
   {
      var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var firstToken = new TrackedAsyncDisposable("gen-1");
      var secondToken = new TrackedAsyncDisposable("gen-2");
      var callCount = 0;

      var fakeClient = new ControlledSubscriptionMqttClient(async (_, _, _, token) =>
      {
         var call = Interlocked.Increment(ref callCount);

         if (call == 1)
         {
            firstEntered.TrySetResult();
            await releaseFirst.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
            return firstToken;
         }

         return secondToken;
      });

      await using var receiver = new MqttAuditClientReceiver(fakeClient, new InMemoryAuditSink());

      var firstStart = receiver.StartAsync(ct).AsTask();
      await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await receiver.StopAsync();
      await receiver.StartAsync(ct);

      releaseFirst.TrySetResult();
      await firstStart.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(receiver.IsRunning).IsTrue();
      await Assert.That(firstToken.IsDisposed).IsTrue();
      await Assert.That(secondToken.IsDisposed).IsFalse();

      await receiver.StopAsync();
      await Assert.That(secondToken.IsDisposed).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task StartAsyncRollsBackAndDisposesPartialSubscriptionsWhenLaterFilterFails(CancellationToken ct)
   {
      var firstToken = new TrackedAsyncDisposable("partial-1");
      var callCount = 0;

      var fakeClient = new ControlledSubscriptionMqttClient((_, _, _, _) =>
      {
         var call = Interlocked.Increment(ref callCount);

         if (call == 1)
         {
            return Task.FromResult<IAsyncDisposable>(firstToken);
         }

         if (call == 2)
         {
            throw new InvalidOperationException("Second filter failed");
         }

         return Task.FromResult<IAsyncDisposable>(new TrackedAsyncDisposable($"retry-{call.ToString(CultureInfo.InvariantCulture)}"));
      });

      var options = new MqttAuditReceiverOptions();
      options.TopicFilters.Add("beskar/audit/a/#");
      options.TopicFilters.Add("beskar/audit/b/#");

      await using var receiver = new MqttAuditClientReceiver(fakeClient, new InMemoryAuditSink(), options);

      await Assert.That(async () => await receiver.StartAsync(ct)).Throws<InvalidOperationException>();
      await Assert.That(receiver.IsRunning).IsFalse();
      await Assert.That(firstToken.IsDisposed).IsTrue();

      await receiver.StartAsync(ct);
      await Assert.That(receiver.IsRunning).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task FailAckOnErrorTrueSetsSpecificPubAckReasonCodesOnMessageContext(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "ack-true-secret";

      var publisher = await harness.ConnectClientAsync("ack-true-pub");
      var subscriber = await harness.ConnectClientAsync("ack-true-sub");

      var recordedReasonCodes = new ConcurrentDictionary<string, TaskCompletionSource<PubAckReasonCode>>(StringComparer.Ordinal);
      recordedReasonCodes["beskar/audit/guild/g-1/sec/missing"] = new(TaskCreationOptions.RunContinuationsAsynchronously);
      recordedReasonCodes["beskar/audit/guild/g-1/sec/invalid"] = new(TaskCreationOptions.RunContinuationsAsynchronously);
      recordedReasonCodes["beskar/audit/guild/g-1/sec/malformed"] = new(TaskCreationOptions.RunContinuationsAsynchronously);
      recordedReasonCodes["beskar/audit/guild/g-1/sec/sinkfail"] = new(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = new MqttAuditClientReceiver(
         subscriber,
         new FailingAuditSink("sink boom"),
         new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            FailAckOnError = true
         });

      await receiver.StartAsync(ct);

      using var observer = subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (recordedReasonCodes.TryGetValue(ctx.Message.Topic, out var tcs))
         {
            tcs.TrySetResult(ctx.ReasonCode);
         }

         return ValueTask.CompletedTask;
      });

      var keyBytes = Encoding.UTF8.GetBytes(secret);
      var validPayload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "sinkfail", category: "sec", scopeId: "g-1"));
      var malformedPayload = "{corrupt"u8.ToArray();

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/missing")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/invalid")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, "sha256=" + new string('0', 64))
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/malformed")
            .WithPayload(malformedPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(
               AuditMqttHeaderNames.DefaultSignatureHeader,
               AuditMqttSignature.ComputeSignature("beskar/audit/guild/g-1/sec/malformed".AsSpan(), malformedPayload, keyBytes))
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/sinkfail")
            .WithPayload(validPayload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(
               AuditMqttHeaderNames.DefaultSignatureHeader,
               AuditMqttSignature.ComputeSignature("beskar/audit/guild/g-1/sec/sinkfail".AsSpan(), validPayload, keyBytes))
            .Build(),
         ct);

      var missingCode = await recordedReasonCodes["beskar/audit/guild/g-1/sec/missing"].Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var invalidCode = await recordedReasonCodes["beskar/audit/guild/g-1/sec/invalid"].Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var malformedCode = await recordedReasonCodes["beskar/audit/guild/g-1/sec/malformed"].Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var sinkFailCode = await recordedReasonCodes["beskar/audit/guild/g-1/sec/sinkfail"].Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(missingCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(invalidCode).IsEqualTo(PubAckReasonCode.NotAuthorized);
      await Assert.That(malformedCode).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(sinkFailCode).IsEqualTo(PubAckReasonCode.UnspecifiedError);
   }

   [Test]
   [Timeout(10_000)]
   public async Task FailAckOnErrorFalseKeepsSuccessPubAckReasonCodeForAllErrors(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "ack-false-secret";

      var publisher = await harness.ConnectClientAsync("ack-false-pub");
      var subscriber = await harness.ConnectClientAsync("ack-false-sub");

      var missingReason = new TaskCompletionSource<PubAckReasonCode>(TaskCreationOptions.RunContinuationsAsynchronously);
      var sinkReason = new TaskCompletionSource<PubAckReasonCode>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = new MqttAuditClientReceiver(
         subscriber,
         new FailingAuditSink("sink boom"),
         new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            FailAckOnError = false
         });

      await receiver.StartAsync(ct);

      using var observer = subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (ctx.Message.Topic.EndsWith("/missing", StringComparison.Ordinal))
         {
            missingReason.TrySetResult(ctx.ReasonCode);
         }
         else if (ctx.Message.Topic.EndsWith("/sinkfail", StringComparison.Ordinal))
         {
            sinkReason.TrySetResult(ctx.ReasonCode);
         }

         return ValueTask.CompletedTask;
      });

      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "sinkfail"));
      const string sinkTopic = "beskar/audit/guild/g-1/sec/sinkfail";
      var sig = AuditMqttSignature.ComputeSignature(sinkTopic.AsSpan(), payload, Encoding.UTF8.GetBytes(secret));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/missing")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(sinkTopic)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, sig)
            .Build(),
         ct);

      await Assert.That(await missingReason.Task.WaitAsync(TimeSpan.FromSeconds(10), ct)).IsEqualTo(PubAckReasonCode.Success);
      await Assert.That(await sinkReason.Task.WaitAsync(TimeSpan.FromSeconds(10), ct)).IsEqualTo(PubAckReasonCode.Success);
      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(receiver.TotalSinkErrors).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task RejectsDuplicateAndMixedCaseSignatureHeadersEndToEnd(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "rec-dup-sig-secret";

      var publisher = await harness.ConnectClientAsync("rec-dup-pub");
      var subscriber = await harness.ConnectClientAsync("rec-dup-sub");

      var rejected = new ConcurrentQueue<MqttAuditMessageRejectedEvent>();
      var twoRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var accepted = new ConcurrentQueue<AuditRecord>();
      var validArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            accepted.Enqueue(record);
            validArrived.TrySetResult();
            return ValueTask.CompletedTask;
         },
         new MqttAuditReceiverOptions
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
         },
         ct);

      var keyBytes = Encoding.UTF8.GetBytes(secret);
      const string topic1 = "beskar/audit/guild/g-1/sec/dup1";
      const string topic2 = "beskar/audit/guild/g-1/sec/dup2";
      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "dup.payload"));
      var sig1 = AuditMqttSignature.ComputeSignature(topic1.AsSpan(), payload, keyBytes);
      var sig2 = AuditMqttSignature.ComputeSignature(topic2.AsSpan(), payload, keyBytes);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(topic1)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", sig1)
            .WithUserProperty("x-beskar-signature", sig1)
            .Build(),
         ct);

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic(topic2)
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty("x-beskar-signature", sig2)
            .WithUserProperty("X-BESKAR-SIGNATURE", sig2)
            .Build(),
         ct);

      await twoRejected.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "clean.after.dup"), ct);

      await validArrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(2);
      await Assert.That(rejected.Count).IsEqualTo(2);
      await Assert.That(rejected.All(static r => r.Reason == MqttAuditRejectReason.InvalidSignature)).IsTrue();
      await Assert.That(accepted.Count).IsEqualTo(1);
      await Assert.That(accepted.TryPeek(out var rec) && rec.EventCode == "clean.after.dup").IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task RejectsCrossTopicReplayedSignedPayloadEndToEnd(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "rec-replay-secret";

      var publisher = await harness.ConnectClientAsync("rec-replay-pub");
      var subscriber = await harness.ConnectClientAsync("rec-replay-sub");

      var rejectedTcs = new TaskCompletionSource<MqttAuditMessageRejectedEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
      var receivedCount = 0;
      var validTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (_, _, _) =>
         {
            Interlocked.Increment(ref receivedCount);
            validTcs.TrySetResult();
            return ValueTask.CompletedTask;
         },
         new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            OnRejectedMessage = ev => rejectedTcs.TrySetResult(ev)
         },
         ct);

      var payload = AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "replayed"));
      var sigForOriginal = AuditMqttSignature.ComputeSignature(
         "beskar/audit/guild/g-99/moderation/replayed".AsSpan(),
         payload,
         Encoding.UTF8.GetBytes(secret));

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-42/moderation/replayed")
            .WithPayload(payload)
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .WithUserProperty(AuditMqttHeaderNames.DefaultSignatureHeader, sigForOriginal)
            .Build(),
         ct);

      var rejected = await rejectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = secret });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "authentic"), ct);

      await validTcs.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(rejected.Reason).IsEqualTo(MqttAuditRejectReason.InvalidSignature);
      await Assert.That(receivedCount).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ThrowingOnRejectedMessageAndOnSinkErrorCallbacksAreIsolated(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("rec-throwcb-pub");
      var subscriber = await harness.ConnectClientAsync("rec-throwcb-sub");

      var malformedReason = new TaskCompletionSource<PubAckReasonCode>(TaskCreationOptions.RunContinuationsAsynchronously);
      var sinkReason = new TaskCompletionSource<PubAckReasonCode>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = new MqttAuditClientReceiver(
         subscriber,
         new FailingAuditSink("boom"),
         new MqttAuditReceiverOptions
         {
            FailAckOnError = true,
            OnRejectedMessage = _ => throw new InvalidOperationException("Reject callback threw"),
            OnSinkError = _ => throw new InvalidOperationException("Sink error callback threw")
         });

      await receiver.StartAsync(ct);

      using var observer = subscriber.AddMessageReceiveHandler((ctx, _) =>
      {
         if (ctx.Message.Topic.EndsWith("/bad", StringComparison.Ordinal))
         {
            malformedReason.TrySetResult(ctx.ReasonCode);
         }
         else
         {
            sinkReason.TrySetResult(ctx.ReasonCode);
         }

         return ValueTask.CompletedTask;
      });

      await publisher.PublishAsync(
         PublishOptions.Create()
            .WithTopic("beskar/audit/guild/g-1/sec/bad")
            .WithPayload("{not-json")
            .WithQualityOfService(QualityOfServiceType.AtLeastOnce)
            .Build(),
         ct);

      using var sink = new MqttAuditSink(publisher);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "trigger.sink"), ct);

      await Assert.That(await malformedReason.Task.WaitAsync(TimeSpan.FromSeconds(10), ct)).IsEqualTo(PubAckReasonCode.PayloadFormatInvalid);
      await Assert.That(await sinkReason.Task.WaitAsync(TimeSpan.FromSeconds(10), ct)).IsEqualTo(PubAckReasonCode.UnspecifiedError);
      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(1);
      await Assert.That(receiver.TotalSinkErrors).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentMultiPublisherStressDeliversExactRecordCountDeterministically(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const int publisherCount = 4;
      const int recordsPerPublisher = 25;
      const int totalExpected = publisherCount * recordsPerPublisher;

      var subscriber = await harness.ConnectClientAsync("stress-sub");
      var receivedIds = new ConcurrentBag<AuditRecordId>();
      var allCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var completedCounter = 0;

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            receivedIds.Add(record.Id);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      using var completionObserver = subscriber.AddMessageReceiveHandler((_, _) =>
      {
         if (Interlocked.Increment(ref completedCounter) == totalExpected)
         {
            allCompleted.TrySetResult();
         }

         return ValueTask.CompletedTask;
      });

      var publishTasks = new Task[publisherCount];

      for (var p = 0; p < publisherCount; p++)
      {
         var publisherIndex = p;
         var pubClient = await harness.ConnectClientAsync($"stress-pub-{publisherIndex.ToString(CultureInfo.InvariantCulture)}");

         publishTasks[p] = Task.Run(async () =>
         {
            using var sink = new MqttAuditSink(pubClient);

            for (var i = 0; i < recordsPerPublisher; i++)
            {
               var record = MqttTestHarness.CreateRecord(
                  eventCode: $"stress.p{publisherIndex.ToString(CultureInfo.InvariantCulture)}.i{i.ToString(CultureInfo.InvariantCulture)}",
                  sequence: i + 1);

               await sink.WriteAsync(record, ct);
            }
         }, ct);
      }

      await Task.WhenAll(publishTasks);
      await allCompleted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(receivedIds.Count).IsEqualTo(totalExpected);
      await Assert.That(receivedIds.Distinct().Count()).IsEqualTo(totalExpected);
      await Assert.That(receiver.TotalRecordsIngested).IsEqualTo(totalExpected);
   }

   [Test]
   [Timeout(10_000)]
   public async Task CustomSignatureHeaderNameValidatesSignedMessagesOnReceiver(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "rec-custom-hdr-secret";
      const string customHeader = "x-audit-hmac-v2";

      var publisher = await harness.ConnectClientAsync("rec-chdr-pub");
      var subscriber = await harness.ConnectClientAsync("rec-chdr-sub");

      var arrived = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subscriber.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            arrived.TrySetResult(record);
            return ValueTask.CompletedTask;
         },
         new MqttAuditReceiverOptions
         {
            HmacSecret = secret,
            SignatureHeaderName = customHeader
         },
         ct);

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         SignatureHeaderName = customHeader
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "custom.hdr.ok"), ct);

      var received = await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.EventCode).IsEqualTo("custom.hdr.ok");
      await Assert.That(receiver.TotalRejectedMessages).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorGuardsNullArgumentsAndNullTopicConvention(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("rec-guard-client");
      var sink = new InMemoryAuditSink();
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> handler = static (_, _, _) => ValueTask.CompletedTask;

      await Assert.That(() => new MqttAuditClientReceiver(null!, sink)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttAuditClientReceiver(client, (IAuditSink)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttAuditClientReceiver(null!, handler)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttAuditClientReceiver(client, (Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new MqttAuditClientReceiver(client, sink, new MqttAuditReceiverOptions { TopicConvention = null! })).Throws<ArgumentException>();
   }
}
