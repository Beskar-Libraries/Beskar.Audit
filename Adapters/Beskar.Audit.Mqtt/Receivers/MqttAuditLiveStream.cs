using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Mqtt.Common.Handlers.Contexts;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Collections;

namespace Beskar.Audit.Mqtt.Receivers;

/// <summary>
/// Distributed <see cref="IAuditLiveStream"/> backed by <see cref="IMqttClient"/>.
/// <see cref="Publish"/> enqueues records non-blockingly for asynchronous MQTT publishing, while
/// <see cref="SubscribeAsync"/> opens a live broker-filtered MQTT stream mapped to <see cref="AuditScopeKey"/> topics.
/// </summary>
public sealed class MqttAuditLiveStream : IAuditLiveStream, IAsyncDisposable
{
   private const int DefaultSubscriptionChannelCapacity = 1024;
   private static readonly TimeSpan ShutdownDrainTimeout = TimeSpan.FromSeconds(5);

   private readonly IMqttClient _client;
   private readonly MqttAuditSink _sink;
   private readonly MqttAuditReceiverOptions _receiverOptions;
   private readonly byte[]? _verifyHmacKey;
   private readonly byte[] _verifySignatureHeaderUtf8;
   private readonly Channel<AuditRecord> _publishChannel;
   private readonly Task _publishWorker;
   private readonly Lock _flushGate = new();
   private readonly Lock _verifyKeyLock = new();
   private readonly Lock _disposeCtsLock = new();
   private readonly CancellationTokenSource _disposeCts = new();
   private readonly CancellationTokenSource _shutdownDrainCts = new();

   private TaskCompletionSource _progressSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private long _enqueuedCount;
   private long _processedCount;
   private long _droppedPublishCount;
   private int _disposed;

   /// <summary>Total number of records dropped from the non-blocking outbound publish buffer due to overflow.</summary>
   public long DroppedPublishCount => Volatile.Read(ref _droppedPublishCount);

   /// <summary>Creates a distributed MQTT live stream using <paramref name="client"/>.</summary>
   public MqttAuditLiveStream(
      IMqttClient client,
      MqttAuditSinkOptions? sinkOptions = null,
      MqttAuditReceiverOptions? receiverOptions = null,
      int outboundBufferCapacity = 1024)
   {
      _client = client ?? throw new ArgumentNullException(nameof(client));

      var resolvedSinkOptions = sinkOptions ?? new MqttAuditSinkOptions { ThrowOnPublishFailure = false };

      if (resolvedSinkOptions.TopicConvention is null)
      {
         throw new ArgumentException("Sink TopicConvention cannot be null.", nameof(sinkOptions));
      }

      var resolvedReceiverOptions = receiverOptions ?? new MqttAuditReceiverOptions
      {
         TopicConvention = resolvedSinkOptions.TopicConvention,
         HmacSecret = resolvedSinkOptions.HmacSecret,
         SignatureHeaderName = resolvedSinkOptions.SignatureHeaderName
      };

      if (resolvedReceiverOptions.TopicConvention is null)
      {
         throw new ArgumentException("Receiver TopicConvention cannot be null.", nameof(receiverOptions));
      }

      _sink = new MqttAuditSink(client, resolvedSinkOptions);
      _receiverOptions = resolvedReceiverOptions;

      var headerName = string.IsNullOrWhiteSpace(_receiverOptions.SignatureHeaderName)
         ? AuditMqttHeaderNames.DefaultSignatureHeader
         : _receiverOptions.SignatureHeaderName;

      _verifySignatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);

      if (!string.IsNullOrEmpty(_receiverOptions.HmacSecret))
      {
         _verifyHmacKey = Encoding.UTF8.GetBytes(_receiverOptions.HmacSecret);
      }

      _publishChannel = Channel.CreateBounded<AuditRecord>(
         new BoundedChannelOptions(Math.Max(1, outboundBufferCapacity))
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropOldest
         },
         itemDropped: _ =>
         {
            Interlocked.Increment(ref _droppedPublishCount);
            Interlocked.Increment(ref _processedCount);
            SignalProgress();
         });

      _publishWorker = Task.Run(PublishLoopAsync);
   }

   /// <inheritdoc />
   public void Publish(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      Interlocked.Increment(ref _enqueuedCount);

      if (!_publishChannel.Writer.TryWrite(record))
      {
         Interlocked.Increment(ref _processedCount);
         SignalProgress();
      }
   }

   /// <summary>Waits until all records previously queued via <see cref="Publish"/> have been dispatched to the broker.</summary>
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      var target = Volatile.Read(ref _enqueuedCount);

      while (Volatile.Read(ref _processedCount) < target)
      {
         Task waitTask;

         using (_flushGate.EnterScope())
         {
            if (Volatile.Read(ref _processedCount) >= target || _publishWorker.IsCompleted)
            {
               break;
            }

            waitTask = _progressSignal.Task;
         }

         await waitTask.WaitAsync(ct).ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> SubscribeAsync(
      AuditScopeKey? scopeFilter = null,
      AuditSeverity? minSeverity = null,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      CancellationTokenSource? linkedCts = null;

      using (_disposeCtsLock.EnterScope())
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            yield break;
         }

         linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
      }

      using (linkedCts)
      {
         var linkedToken = linkedCts.Token;

         if (scopeFilter is { IsGlobal: false } scoped)
         {
            await foreach (var record in SubscribeScopedAsync(scoped, minSeverity, linkedToken).ConfigureAwait(false))
            {
               yield return record;
            }

            yield break;
         }

         var topicFilter = _receiverOptions.TopicConvention.BuildAllFilter();
         var decoded = new List<AuditRecord>(4);

         await foreach (var message in _client
            .SubscribeStream(topicFilter, _receiverOptions.QualityOfService, _receiverOptions.StreamOptions, linkedToken)
            .ConfigureAwait(false))
         {
            if (!TryDecodeValidatedMessage(message.Topic, message.Payload.Span, message.UserProperties, decoded))
            {
               if (Volatile.Read(ref _disposed) != 0)
               {
                  yield break;
               }

               continue;
            }

            for (var i = 0; i < decoded.Count; i++)
            {
               var record = decoded[i];

               if (!MatchesFilters(record, scopeFilter, minSeverity))
               {
                  continue;
               }

               yield return record;
            }
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      await _disposeCts.CancelAsync().ConfigureAwait(false);
      _publishChannel.Writer.TryComplete();
      _shutdownDrainCts.CancelAfter(ShutdownDrainTimeout);

      try
      {
         await _publishWorker.ConfigureAwait(false);
      }
      catch (OperationCanceledException)
      {
         // ignored
      }
      finally
      {
         _sink.Dispose();

         using (_verifyKeyLock.EnterScope())
         {
            if (_verifyHmacKey is not null)
            {
               CryptographicOperations.ZeroMemory(_verifyHmacKey);
            }
         }

         using (_disposeCtsLock.EnterScope())
         {
            _disposeCts.Dispose();
         }

         _shutdownDrainCts.Dispose();
      }
   }

   private async IAsyncEnumerable<AuditRecord> SubscribeScopedAsync(
      AuditScopeKey scoped,
      AuditSeverity? minSeverity,
      [EnumeratorCancellation] CancellationToken linkedToken)
   {
      var channel = Channel.CreateBounded<AuditRecord>(
         new BoundedChannelOptions(DefaultSubscriptionChannelCapacity)
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
         });

      var scopeTopicFilter = _receiverOptions.TopicConvention.BuildScopeFilter(scoped);
      var batchTopicFilter = _receiverOptions.TopicConvention.BatchTopic;

      IAsyncDisposable? batchSubscription = null;
      IAsyncDisposable? scopeSubscription = null;

      try
      {
         async ValueTask HandleIncomingAsync(MessageReceiveContext context, CancellationToken handlerToken)
         {
            if (Volatile.Read(ref _disposed) != 0 || linkedToken.IsCancellationRequested)
            {
               return;
            }

            var decoded = new List<AuditRecord>(4);

            if (!TryDecodeValidatedMessage(context.Message.Topic, context.Message.Payload.Span, context.Message.UserProperties, decoded))
            {
               return;
            }

            for (var i = 0; i < decoded.Count; i++)
            {
               var record = decoded[i];

               if (!MatchesFilters(record, scoped, minSeverity))
               {
                  continue;
               }

               try
               {
                  await channel.Writer.WriteAsync(record, linkedToken).ConfigureAwait(false);
               }
               catch (ChannelClosedException)
               {
                  return;
               }
               catch (OperationCanceledException)
               {
                  return;
               }
            }
         }

         batchSubscription = await _client
            .SubscribeTopicAsync(batchTopicFilter, HandleIncomingAsync, _receiverOptions.QualityOfService, linkedToken)
            .ConfigureAwait(false);

         scopeSubscription = await _client
            .SubscribeTopicAsync(scopeTopicFilter, HandleIncomingAsync, _receiverOptions.QualityOfService, linkedToken)
            .ConfigureAwait(false);

         await foreach (var record in channel.Reader.ReadAllAsync(linkedToken).ConfigureAwait(false))
         {
            yield return record;
         }
      }
      finally
      {
         channel.Writer.TryComplete();

         if (scopeSubscription is not null)
         {
            await scopeSubscription.DisposeAsync().ConfigureAwait(false);
         }

         if (batchSubscription is not null)
         {
            await batchSubscription.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   private bool TryDecodeValidatedMessage(
      string topic,
      ReadOnlySpan<byte> payload,
      UserPropertyCollection userProperties,
      List<AuditRecord> decoded)
   {
      if (_verifyHmacKey is not null)
      {
         if (!AuditMqttSignature.TryGetUserPropertyValue(
            userProperties,
            _verifySignatureHeaderUtf8,
            out var sig,
            out var isDuplicateSignature))
         {
            NotifyRejected(
               topic,
               isDuplicateSignature ? MqttAuditRejectReason.InvalidSignature : MqttAuditRejectReason.MissingSignature,
               isDuplicateSignature
                  ? "Incoming MQTT audit stream message contained duplicate HMAC signature headers."
                  : "Incoming MQTT audit stream message is missing the required HMAC signature header.");
            return false;
         }

         bool signatureValid;

         using (_verifyKeyLock.EnterScope())
         {
            if (Volatile.Read(ref _disposed) != 0)
            {
               return false;
            }

            signatureValid = AuditMqttSignature.VerifySignature(
               topic.AsSpan(),
               payload,
               sig.Span,
               _verifyHmacKey);
         }

         if (!signatureValid)
         {
            NotifyRejected(
               topic,
               MqttAuditRejectReason.InvalidSignature,
               "Incoming MQTT audit stream message failed HMAC-SHA256 signature verification.");
            return false;
         }
      }

      decoded.Clear();
      var allValid = AuditMqttWireCodec.TryDeserializePayload(payload, decoded, out var failedLines);

      if (!allValid || decoded.Count == 0 || failedLines > 0)
      {
         NotifyRejected(
            topic,
            MqttAuditRejectReason.MalformedPayload,
            "Incoming MQTT audit stream message contained malformed JSON/NDJSON.");
         return false;
      }

      return true;
   }

   private void NotifyRejected(string topic, MqttAuditRejectReason reason, string detail)
   {
      var callback = _receiverOptions.OnRejectedMessage;

      if (callback is null)
      {
         return;
      }

      InvokeCallbackSafely(callback, new MqttAuditMessageRejectedEvent(topic, null, reason, detail));
   }

   private static void InvokeCallbackSafely<T>(Action<T>? callback, T argument)
   {
      if (callback is null)
      {
         return;
      }

      try
      {
         callback(argument);
      }
      catch
      {
         // User callback exceptions must not interrupt live stream processing.
      }
   }

   private bool MatchesFilters(AuditRecord record, AuditScopeKey? scopeFilter, AuditSeverity? minSeverity)
   {
      if (scopeFilter.HasValue && !record.ScopeKey.Equals(scopeFilter.Value))
      {
         return false;
      }

      if (minSeverity.HasValue && record.Severity < minSeverity.Value)
      {
         return false;
      }

      if (_receiverOptions.Filter is not null && !_receiverOptions.Filter(record))
      {
         return false;
      }

      return true;
   }

   private async Task PublishLoopAsync()
   {
      try
      {
         await foreach (var record in _publishChannel.Reader.ReadAllAsync(_shutdownDrainCts.Token).ConfigureAwait(false))
         {
            try
            {
               await _sink.WriteAsync(record, _shutdownDrainCts.Token).ConfigureAwait(false);
            }
            catch
            {
               // MqttAuditSink already reports failures via OnPublishError.
            }
            finally
            {
               Interlocked.Increment(ref _processedCount);
               SignalProgress();
            }
         }
      }
      catch (OperationCanceledException)
      {
         // ignored
      }
      finally
      {
         SignalProgress();
      }
   }

   private void SignalProgress()
   {
      TaskCompletionSource previous;

      using (_flushGate.EnterScope())
      {
         previous = _progressSignal;
         _progressSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      }

      previous.TrySetResult();
   }
}
