using System.Globalization;
using System.Net;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;

namespace Beskar.Audit.Mqtt.Tests;

internal sealed class MqttTestHarness : IAsyncDisposable
{
   public static readonly DateTimeOffset FixedUtc = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

   private readonly List<IMqttClient> _clients = [];
   private readonly EndPoint _endPoint;
   private readonly bool _useTcp;

   public MqttServer Server { get; }

   private MqttTestHarness(MqttServer server, EndPoint endPoint, bool useTcp)
   {
      Server = server;
      _endPoint = endPoint;
      _useTcp = useTcp;
   }

   public static async Task<MqttTestHarness> StartMemoryAsync()
   {
      var endPoint = new MemoryEndPoint($"beskar-audit-mqtt-{Guid.NewGuid():N}");
      var server = MqttServerFactory.CreateBuilder()
         .UseMemory(endPoint)
         .WithDefaultClientIdGenerator()
         .Build();

      var started = await server.StartAsync();

      if (started.Failed)
      {
         throw new InvalidOperationException($"Failed to start memory MQTT server: {started.Error.Detail}");
      }

      return new MqttTestHarness(server, endPoint, useTcp: false);
   }

   public static async Task<MqttTestHarness> StartTcpAsync()
   {
      var server = MqttServerFactory.CreateBuilder()
         .UseTcp(new IPEndPoint(IPAddress.Loopback, 0))
         .WithDefaultClientIdGenerator()
         .Build();

      var started = await server.StartAsync();

      if (started.Failed)
      {
         throw new InvalidOperationException($"Failed to start TCP MQTT server: {started.Error.Detail}");
      }

      var localEndPoint = (IPEndPoint)server.Listeners[0].LocalAddress;

      return new MqttTestHarness(server, localEndPoint, useTcp: true);
   }

   public async Task<IMqttClient> ConnectClientAsync(
      string clientId,
      MqttProtocolVersion protocolVersion = MqttProtocolVersion.V50)
   {
      var client = _useTcp
         ? MqttClientFactory.CreateTcp()
         : MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      var connectOptions = new ConnectOptionsBuilder(_endPoint)
         .WithClientId(clientId)
         .WithProtocolVersion(protocolVersion)
         .WithCleanSession(true)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build();

      var result = await client.ConnectAsync(connectOptions);

      if (result.Failed)
      {
         await client.DisposeAsync();
         throw new InvalidOperationException($"Client '{clientId}' failed to connect: {result.Error.Detail}");
      }

      _clients.Add(client);

      return client;
   }

   public async Task ReconnectClientAsync(
      IMqttClient client,
      string clientId,
      MqttProtocolVersion protocolVersion = MqttProtocolVersion.V50)
   {
      if (client.IsConnected)
      {
         await client.DisconnectAsync(new DisconnectOptions());
      }

      var connectOptions = new ConnectOptionsBuilder(_endPoint)
         .WithClientId(clientId)
         .WithProtocolVersion(protocolVersion)
         .WithCleanSession(true)
         .WithTimeout(TimeSpan.FromSeconds(5))
         .Build();

      var result = await client.ConnectAsync(connectOptions);

      if (result.Failed)
      {
         throw new InvalidOperationException($"Client '{clientId}' failed to reconnect: {result.Error.Detail}");
      }
   }

   public Task WaitForSubscriptionAsync(string expectedTopicFilter, CancellationToken ct = default)
   {
      var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      IDisposable? token = null;

      token = Server.Events.OnSubscribe.Add((ctx, _) =>
      {
         if (string.Equals(ctx.TopicFilter, expectedTopicFilter, StringComparison.Ordinal))
         {
            token?.Dispose();
            tcs.TrySetResult();
         }
      });

      return tcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
   }

   public Task WaitForUnsubscriptionAsync(string expectedTopicFilter, CancellationToken ct = default)
   {
      var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      IDisposable? token = null;

      token = Server.Events.OnUnsubscribe.Add((ctx, _) =>
      {
         if (string.Equals(ctx.TopicFilter, expectedTopicFilter, StringComparison.Ordinal))
         {
            token?.Dispose();
            tcs.TrySetResult();
         }
      });

      return tcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
   }

   public static AuditRecord CreateRecord(
      string eventCode = "guild.member.banned",
      string category = "moderation",
      AuditSeverity severity = AuditSeverity.Warning,
      string? scopeType = "guild",
      string? scopeId = "g-42",
      string? actorId = "u-mod",
      string? targetId = "u-raider",
      string? traceId = "trace-123",
      long sequence = 1)
      => new()
      {
         Id = AuditRecordId.NewId(FixedUtc),
         OccurredAtUtc = FixedUtc,
         EventCode = eventCode,
         EventVersion = 2,
         Category = category,
         Severity = severity,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         SubjectId = "sub-99",
         Message = $"{actorId} triggered {eventCode}",
         PayloadJson = """{"reason":"spam","days":7}""",
         ExtraJson = """{"region":"eu"}""",
         TraceId = traceId,
         CorrelationId = "corr-456",
         OperationId = AuditOperationId.NewId(),
         ClientIp = "198.51.100.7",
         UserAgent = "BeskarTest/1.0",
         ScopeSequence = new AuditSequenceNumber(sequence),
         PreviousHash = AuditHash.Genesis,
         Hash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture)
      };

   public async ValueTask DisposeAsync()
   {
      for (var i = 0; i < _clients.Count; i++)
      {
         try
         {
            if (_clients[i].IsConnected)
            {
               await _clients[i].DisconnectAsync(new DisconnectOptions());
            }
         }
         catch
         {
         }

         await _clients[i].DisposeAsync();
      }

      _clients.Clear();

      await Server.StopAsync();
      await Server.DisposeAsync();
   }
}
