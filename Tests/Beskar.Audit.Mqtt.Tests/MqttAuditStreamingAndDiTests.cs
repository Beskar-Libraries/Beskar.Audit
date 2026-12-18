using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Mqtt.DependencyInjection;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Mqtt.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class MqttAuditStreamingAndDiTests
{
   [Test]
   [Timeout(10_000)]
   public async Task SubscribeAuditStreamYieldsFilteredSingleAndBatchedRecords(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("pub-stream");
      var subscriber = await harness.ConnectClientAsync("sub-stream");

      const string secret = "stream-hmac-secret";
      var subscribeReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);

      var collected = new List<AuditRecord>();
      var readerTask = Task.Run(async () =>
      {
         var receiverOptions = new MqttAuditReceiverOptions
         {
            HmacSecret = secret
         };

         await foreach (var record in subscriber.SubscribeAuditStreamAsync(
            topicFilter: "beskar/audit/#",
            options: receiverOptions,
            scopeFilter: new AuditScopeKey("guild", "g-42"),
            minSeverity: AuditSeverity.Warning,
            ct: ct))
         {
            collected.Add(record);

            if (collected.Count == 2)
            {
               break;
            }
         }
      }, ct);

      await subscribeReady;

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "ignored.low", severity: AuditSeverity.Info, scopeId: "g-42"),
            MqttTestHarness.CreateRecord(eventCode: "ignored.scope", severity: AuditSeverity.Critical, scopeId: "g-99"),
            MqttTestHarness.CreateRecord(eventCode: "match.one", severity: AuditSeverity.Warning, scopeId: "g-42"),
            MqttTestHarness.CreateRecord(eventCode: "match.two", severity: AuditSeverity.Security, scopeId: "g-42")
         ],
         ct);

      await readerTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(collected.Count).IsEqualTo(2);
      await Assert.That(collected[0].EventCode).IsEqualTo("match.one");
      await Assert.That(collected[1].EventCode).IsEqualTo("match.two");
   }

   [Test]
   [Timeout(10_000)]
   public async Task MqttAuditLiveStreamPublishesAndSubscribesByScopeAndSeverity(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("live-pub");
      var subClient = await harness.ConnectClientAsync("live-sub");

      const string secret = "live-stream-secret";

      await using var pubLiveStream = new MqttAuditLiveStream(
         pubClient,
         new MqttAuditSinkOptions { HmacSecret = secret });

      await using var subLiveStream = new MqttAuditLiveStream(
         subClient,
         new MqttAuditSinkOptions { HmacSecret = secret });

      var subscribeReady = harness.WaitForSubscriptionAsync("beskar/audit/guild/g-42/#", ct);
      var received = new List<AuditRecord>();

      var consumeTask = Task.Run(async () =>
      {
         await foreach (var record in subLiveStream.SubscribeAsync(
            scopeFilter: new AuditScopeKey("guild", "g-42"),
            minSeverity: AuditSeverity.Warning,
            ct: ct))
         {
            received.Add(record);

            if (received.Count == 1)
            {
               break;
            }
         }
      }, ct);

      await subscribeReady;

      pubLiveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "other.guild", severity: AuditSeverity.Critical, scopeId: "g-7"));
      pubLiveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "low.sev", severity: AuditSeverity.Info, scopeId: "g-42"));
      pubLiveStream.Publish(MqttTestHarness.CreateRecord(eventCode: "wanted.alert", severity: AuditSeverity.Critical, scopeId: "g-42"));

      await pubLiveStream.FlushAsync(ct);
      await consumeTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("wanted.alert");
   }

   [Test]
   [Timeout(10_000)]
   public async Task DependencyInjectionRegistersSinkLiveStreamAndReceiver(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("di-pub");
      var subClient = await harness.ConnectClientAsync("di-sub");

      var sinkDone = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
      var collector = new CallbackAuditSink((records, _) =>
      {
         sinkDone.TrySetResult(records[0]);
         return ValueTask.CompletedTask;
      });

      var services = new ServiceCollection();
      services.AddSingleton<IMqttClient>(pubClient);

      services.AddBeskarAudit()
         .AddMqttSink(o => o.HmacSecret = "di-secret")
         .AddMqttLiveStream(o => o.HmacSecret = "di-secret")
         .AddMqttClientReceiver(subClient, collector, o => o.HmacSecret = "di-secret");

      await using var provider = services.BuildServiceProvider();

      var sink = provider.GetRequiredService<IAuditSink>();
      var liveStream = provider.GetRequiredService<IAuditLiveStream>();
      var receiver = provider.GetRequiredService<MqttAuditClientReceiver>();

      await Assert.That(sink).IsTypeOf<MqttAuditSink>();
      await Assert.That(liveStream).IsTypeOf<MqttAuditLiveStream>();

      await receiver.StartAsync(ct);
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "di.routed"), ct);

      var arrived = await sinkDone.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(arrived.EventCode).IsEqualTo("di.routed");
   }
}
