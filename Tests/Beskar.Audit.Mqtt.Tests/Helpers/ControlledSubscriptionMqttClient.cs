using Beskar.Memory.Results;
using Beskar.Memory.Results.Errors;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Common.Builders.Subscribing;
using Beskar.Mqtt.Common.Builders.Unsubscribing;
using Beskar.Mqtt.Common.Handlers.Contexts;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Common.Models;
using Beskar.Mqtt.Common.Options;
using Beskar.Mqtt.Common.Serialization;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Protocol.Models;
using Beskar.Mqtt.Protocol.Results;

namespace Beskar.Audit.Mqtt.Tests.Helpers;

internal sealed class ControlledSubscriptionMqttClient(
   Func<string, Func<MessageReceiveContext, CancellationToken, ValueTask>, QualityOfServiceType, CancellationToken, Task<IAsyncDisposable>> subscribeTopicHandler) : IMqttClient
{
   public bool IsConnected => true;

   public Task<IAsyncDisposable> SubscribeTopicAsync(
      string topicFilter,
      Func<MessageReceiveContext, CancellationToken, ValueTask> handler,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      CancellationToken ct = default)
      => subscribeTopicHandler(topicFilter, handler, qos, ct);

   public Task<Result<ClientConnectResult, StringError>> ConnectAsync(ConnectOptions options, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task DisconnectAsync(DisconnectOptions? options = null, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<Result<PublishResult, StringError>> PublishAsync(PublishOptions options, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<Result<MqttResponseContext, StringError>> RequestAsync(PublishOptions options, TimeSpan timeout, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<Result<MqttResponseContext, StringError>> RequestAsync(string topic, ReadOnlyMemory<byte> payload, TimeSpan timeout, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<Result<SubscribeResult, StringError>> SubscribeAsync(SubscribeOptions options, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<Result<UnsubscribeResult, StringError>> UnsubscribeAsync(UnsubscribeOptions options, CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<VoidResult<StringError>> PingAsync(CancellationToken ct = default)
      => throw new NotSupportedException();

   public IDisposable AddMessageReceiveHandler(Func<MessageReceiveContext, CancellationToken, ValueTask> handler)
      => throw new NotSupportedException();

   public IDisposable AddConnectingHandler(Func<ClientConnectingContext, CancellationToken, ValueTask> handler)
      => throw new NotSupportedException();

   public IDisposable AddConnectedHandler(Func<ClientConnectedContext, CancellationToken, ValueTask> handler)
      => throw new NotSupportedException();

   public IDisposable AddDisconnectedHandler(Func<ClientDisconnectedContext, CancellationToken, ValueTask> handler)
      => throw new NotSupportedException();

   public IAsyncEnumerable<MqttPublishMessage> SubscribeStream(
      string topicFilter,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      StreamSubscriptionOptions? options = null,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public IAsyncEnumerable<T> SubscribeStream<T>(
      string topicFilter,
      Func<ReadOnlyMemory<byte>, T> decoder,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      StreamSubscriptionOptions? options = null,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public IAsyncEnumerable<T> SubscribeStream<T>(
      string topicFilter,
      IMqttPayloadDecoder<T> decoder,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      StreamSubscriptionOptions? options = null,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<IAsyncDisposable> SubscribeTopicAsync<T>(
      string topicFilter,
      Func<T, MessageReceiveContext, CancellationToken, ValueTask> handler,
      Func<ReadOnlyMemory<byte>, T> decoder,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<IAsyncDisposable> SubscribeTopicAsync<T>(
      string topicFilter,
      Func<T, MessageReceiveContext, CancellationToken, ValueTask> handler,
      IMqttPayloadDecoder<T> decoder,
      QualityOfServiceType qos = QualityOfServiceType.AtMostOnce,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<T> WaitForMessageAsync<T>(
      string topicFilter,
      Func<ReadOnlyMemory<byte>, T> decoder,
      Func<T, bool>? predicate = null,
      TimeSpan timeout = default,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public Task<T> WaitForMessageAsync<T>(
      string topicFilter,
      IMqttPayloadDecoder<T> decoder,
      Func<T, bool>? predicate = null,
      TimeSpan timeout = default,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask DisposeAsync()
      => ValueTask.CompletedTask;
}
