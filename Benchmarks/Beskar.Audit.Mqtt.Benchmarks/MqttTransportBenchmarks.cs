using System.Globalization;
using System.Net;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Server;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;

namespace Beskar.Audit.Mqtt.Benchmarks;

[MemoryDiagnoser]
public class MqttTransportBenchmarks
{
   private const string SharedHmacSecret = "beskar-mqtt-transport-bench-secret";

   [Params(10, 100)]
   public int BatchSize { get; set; }

   private AuditRecord[] _records = null!;
   private MqttServer _memoryServer = null!;
   private MqttServer _tcpServer = null!;
   private MqttServerAuditBridge _consumeBridge = null!;
   private IMqttClient _memPubClient = null!;
   private IMqttClient _memSubClient = null!;
   private IMqttClient _tcpPubClient = null!;
   private MqttAuditClientReceiver _memReceiver = null!;
   private CountingBenchmarkSink _receiverCounter = null!;

   private MqttAuditSink _memQos0Sink = null!;
   private MqttAuditSink _memQos1Sink = null!;
   private MqttAuditSink _memQos1HmacSink = null!;
   private MqttAuditSink _memBatchNdjsonHmacSink = null!;
   private MqttAuditSink _memBridgeConsumeSink = null!;
   private MqttAuditSink _tcpBatchNdjsonHmacSink = null!;

   [GlobalSetup]
   public async Task Setup()
   {
      var fixedUtc = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      _records = new AuditRecord[BatchSize];

      for (var i = 0; i < BatchSize; i++)
      {
         _records[i] = new AuditRecord
         {
            Id = AuditRecordId.NewId(fixedUtc),
            OccurredAtUtc = fixedUtc,
            EventCode = "fleet.telemetry.ping",
            EventVersion = 1,
            Category = "telemetry",
            Severity = AuditSeverity.Info,
            ScopeType = "fleet",
            ScopeId = $"f-{(i % 4).ToString(CultureInfo.InvariantCulture)}",
            ActorId = "edge-gw",
            TargetId = $"sensor-{i.ToString(CultureInfo.InvariantCulture)}",
            Message = "Telemetry pulse",
            PayloadJson = """{"temp":22.5,"ok":true}"""
         };
      }

      var memEndPoint = new MemoryEndPoint($"beskar-audit-mqtt-bench-{Guid.NewGuid():N}");

      _memoryServer = MqttServerFactory.CreateBuilder()
         .UseMemory(memEndPoint)
         .WithDefaultClientIdGenerator()
         .Build();

      var memStart = await _memoryServer.StartAsync();

      if (memStart.Failed)
      {
         throw new InvalidOperationException($"Failed to start memory MQTT broker: {memStart.Error.Detail}");
      }

      var bridgeConvention = new AuditMqttTopicConvention("bench/bridge");
      _consumeBridge = _memoryServer.AddAuditIngestion(
         NullAuditSink.Instance,
         new MqttServerAuditOptions
         {
            TopicConvention = bridgeConvention,
            HmacSecret = SharedHmacSecret,
            ConsumeMatchedMessages = true
         });

      _tcpServer = MqttServerFactory.CreateBuilder()
         .UseTcp(new IPEndPoint(IPAddress.Loopback, 0))
         .WithDefaultClientIdGenerator()
         .Build();

      var tcpStart = await _tcpServer.StartAsync();

      if (tcpStart.Failed)
      {
         throw new InvalidOperationException($"Failed to start TCP MQTT broker: {tcpStart.Error.Detail}");
      }

      var tcpEndPoint = (IPEndPoint)_tcpServer.Listeners[0].LocalAddress;

      _memPubClient = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));
      _memSubClient = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));
      _tcpPubClient = MqttClientFactory.CreateTcp();

      await ConnectAsync(_memPubClient, memEndPoint, "bench-mem-pub");
      await ConnectAsync(_memSubClient, memEndPoint, "bench-mem-sub");
      await ConnectAsync(_tcpPubClient, tcpEndPoint, "bench-tcp-pub");

      var pubSubConvention = new AuditMqttTopicConvention("bench/pubsub");
      _receiverCounter = new CountingBenchmarkSink();
      _memReceiver = await _memSubClient.StartAuditReceiverAsync(
         _receiverCounter,
         new MqttAuditReceiverOptions
         {
            TopicConvention = pubSubConvention,
            HmacSecret = SharedHmacSecret
         });

      var rawConvention = new AuditMqttTopicConvention("bench/raw");

      _memQos0Sink = new MqttAuditSink(_memPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = rawConvention,
         QualityOfService = QualityOfServiceType.AtMostOnce,
         BatchMode = AuditMqttBatchMode.PerRecord
      });

      _memQos1Sink = new MqttAuditSink(_memPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = rawConvention,
         QualityOfService = QualityOfServiceType.AtLeastOnce,
         BatchMode = AuditMqttBatchMode.PerRecord
      });

      _memQos1HmacSink = new MqttAuditSink(_memPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = rawConvention,
         QualityOfService = QualityOfServiceType.AtLeastOnce,
         BatchMode = AuditMqttBatchMode.PerRecord,
         HmacSecret = SharedHmacSecret
      });

      _memBatchNdjsonHmacSink = new MqttAuditSink(_memPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = pubSubConvention,
         QualityOfService = QualityOfServiceType.AtLeastOnce,
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage,
         HmacSecret = SharedHmacSecret
      });

      _memBridgeConsumeSink = new MqttAuditSink(_memPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = bridgeConvention,
         QualityOfService = QualityOfServiceType.AtLeastOnce,
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage,
         HmacSecret = SharedHmacSecret
      });

      _tcpBatchNdjsonHmacSink = new MqttAuditSink(_tcpPubClient, new MqttAuditSinkOptions
      {
         TopicConvention = rawConvention,
         QualityOfService = QualityOfServiceType.AtLeastOnce,
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage,
         HmacSecret = SharedHmacSecret
      });
   }

   [GlobalCleanup]
   public async Task Cleanup()
   {
      _memQos0Sink.Dispose();
      _memQos1Sink.Dispose();
      _memQos1HmacSink.Dispose();
      _memBatchNdjsonHmacSink.Dispose();
      _memBridgeConsumeSink.Dispose();
      _tcpBatchNdjsonHmacSink.Dispose();
      _consumeBridge.Dispose();

      await _memReceiver.DisposeAsync();

      await DisconnectAndDisposeAsync(_memPubClient);
      await DisconnectAndDisposeAsync(_memSubClient);
      await DisconnectAndDisposeAsync(_tcpPubClient);

      await _memoryServer.StopAsync();
      await _memoryServer.DisposeAsync();

      await _tcpServer.StopAsync();
      await _tcpServer.DisposeAsync();
   }

   [Benchmark]
   public ValueTask PublishPerRecordMemoryQos0()
      => _memQos0Sink.WriteBatchAsync(_records);

   [Benchmark]
   public ValueTask PublishPerRecordMemoryQos1()
      => _memQos1Sink.WriteBatchAsync(_records);

   [Benchmark]
   public ValueTask PublishPerRecordMemoryQos1Hmac()
      => _memQos1HmacSink.WriteBatchAsync(_records);

   [Benchmark]
   public ValueTask BrokerBridgeIngestNdjsonHmacMemory()
      => _memBridgeConsumeSink.WriteBatchAsync(_records);

   [Benchmark]
   public async Task EndToEndClientPubSubNdjsonHmacMemory()
   {
      var waitAll = _receiverCounter.ArmWaitAsync(BatchSize);
      await _memBatchNdjsonHmacSink.WriteBatchAsync(_records);
      await waitAll;
   }

   [Benchmark]
   public ValueTask PublishSingleNdjsonBatchTcpQos1Hmac()
      => _tcpBatchNdjsonHmacSink.WriteBatchAsync(_records);

   private static async Task ConnectAsync(IMqttClient client, EndPoint endPoint, string clientId)
   {
      var options = new ConnectOptionsBuilder(endPoint)
         .WithClientId(clientId)
         .WithProtocolVersion(MqttProtocolVersion.V50)
         .WithCleanSession(true)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build();

      var res = await client.ConnectAsync(options);

      if (res.Failed)
      {
         throw new InvalidOperationException($"Client '{clientId}' failed to connect: {res.Error.Detail}");
      }
   }

   private static async Task DisconnectAndDisposeAsync(IMqttClient client)
   {
      if (client.IsConnected)
      {
         await client.DisconnectAsync(new DisconnectOptions());
      }

      await client.DisposeAsync();
   }
}
