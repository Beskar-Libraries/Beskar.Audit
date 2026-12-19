using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Mqtt.DependencyInjection;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Mqtt.Tests.DependencyInjection;

public sealed class MqttAuditBuilderExtensionsTests
{
   [Test]
   [Timeout(10_000)]
   public async Task AddMqttSinkWithExplicitClientRegistersSinkAndConcreteType(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("di-exp-sink-pub");
      var subClient = await harness.ConnectClientAsync("di-exp-sink-sub");

      var arrived = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var receiver = await subClient.StartAuditReceiverAsync(
         (record, _, _) =>
         {
            arrived.TrySetResult(record);
            return ValueTask.CompletedTask;
         },
         ct: ct);

      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddMqttSink(pubClient, o => o.HmacSecret = null);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var interfaceSink = provider.GetRequiredService<IAuditSink>();
      var concreteSink = provider.GetRequiredService<MqttAuditSink>();

      await Assert.That(ReferenceEquals(interfaceSink, concreteSink)).IsTrue();

      await concreteSink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "di.explicit.sink"), ct);

      var received = await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.EventCode).IsEqualTo("di.explicit.sink");
   }

   [Test]
   [Timeout(10_000)]
   public async Task AddMqttLiveStreamWithExplicitClientRegistersLiveStreamAndConcreteType(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("di-exp-live");

      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddMqttLiveStream(
            client,
            configureSink: o => o.HmacSecret = "exp-live-secret",
            configureReceiver: o => o.Filter = static r => r.EventCode == "live.match",
            outboundBufferCapacity: 16);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var liveInterface = provider.GetRequiredService<IAuditLiveStream>();
      var liveConcrete = provider.GetRequiredService<MqttAuditLiveStream>();

      await Assert.That(ReferenceEquals(liveInterface, liveConcrete)).IsTrue();

      var subReady = harness.WaitForSubscriptionAsync("beskar/audit/#", ct);
      var received = new List<AuditRecord>();

      var readerTask = Task.Run(async () =>
      {
         await foreach (var record in liveInterface.SubscribeAsync(ct: ct))
         {
            received.Add(record);
            break;
         }
      }, ct);

      await subReady;

      liveInterface.Publish(MqttTestHarness.CreateRecord(eventCode: "live.skip"));
      liveInterface.Publish(MqttTestHarness.CreateRecord(eventCode: "live.match"));

      await liveConcrete.FlushAsync(ct);
      await readerTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("live.match");
   }

   [Test]
   [Timeout(10_000)]
   public async Task AddMqttClientReceiverWithDiClientResolvesClientAndForwardsRecords(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var pubClient = await harness.ConnectClientAsync("di-rec-pub");
      var subClient = await harness.ConnectClientAsync("di-rec-sub");

      var arrived = new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
      var targetSink = new CallbackAuditSink((records, _) =>
      {
         arrived.TrySetResult(records[0]);
         return ValueTask.CompletedTask;
      });

      var services = new ServiceCollection();
      services.AddSingleton<IMqttClient>(subClient);

      services.AddBeskarAudit()
         .AddMqttClientReceiver(targetSink, o => o.HmacSecret = "di-rec-secret");

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var receiver = provider.GetRequiredService<MqttAuditClientReceiver>();
      await receiver.StartAsync(ct);

      using var sink = new MqttAuditSink(pubClient, new MqttAuditSinkOptions { HmacSecret = "di-rec-secret" });
      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "di.receiver.ok"), ct);

      var received = await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(received.EventCode).IsEqualTo("di.receiver.ok");
   }

   [Test]
   [Timeout(10_000)]
   public async Task MultipleAddMqttSinkRegistrationsPreserveAllSinksAndResolveLastConcrete(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var clientA = await harness.ConnectClientAsync("di-multi-a");
      var clientB = await harness.ConnectClientAsync("di-multi-b");

      var topics = new List<string>();

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         lock (topics)
         {
            topics.Add(ctx.PublishMessage.Topic);
         }
      });

      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddMqttSink(clientA, o => o.TopicConvention = new AuditMqttTopicConvention("stream/alpha"))
         .AddMqttSink(clientB, o => o.TopicConvention = new AuditMqttTopicConvention("stream/beta"));

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var allSinks = provider.GetServices<IAuditSink>().OfType<MqttAuditSink>().ToArray();
      var concreteSink = provider.GetRequiredService<MqttAuditSink>();

      await Assert.That(allSinks.Length).IsEqualTo(2);
      await Assert.That(ReferenceEquals(concreteSink, allSinks[1])).IsTrue();

      var record = MqttTestHarness.CreateRecord(eventCode: "multi.ev");

      await allSinks[0].WriteAsync(record, ct);
      await allSinks[1].WriteAsync(record, ct);

      await Assert.That(topics.Any(static t => t.StartsWith("stream/alpha/", StringComparison.Ordinal))).IsTrue();
      await Assert.That(topics.Any(static t => t.StartsWith("stream/beta/", StringComparison.Ordinal))).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task BuilderExtensionsGuardNullArguments(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("di-guard-client");
      var sink = new InMemoryAuditSink();

      IAuditBuilder nullBuilder = null!;
      var services = new ServiceCollection();
      var builder = services.AddBeskarAudit();

      await Assert.That(() => nullBuilder.AddMqttSink()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddMqttSink(client)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddMqttSink((IMqttClient)null!)).Throws<ArgumentNullException>();

      await Assert.That(() => nullBuilder.AddMqttLiveStream()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddMqttLiveStream(client)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddMqttLiveStream((IMqttClient)null!)).Throws<ArgumentNullException>();

      await Assert.That(() => nullBuilder.AddMqttClientReceiver(sink)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddMqttClientReceiver((IAuditSink)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddMqttClientReceiver(client, sink)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddMqttClientReceiver((IMqttClient)null!, sink)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddMqttClientReceiver(client, null!)).Throws<ArgumentNullException>();
   }
}
