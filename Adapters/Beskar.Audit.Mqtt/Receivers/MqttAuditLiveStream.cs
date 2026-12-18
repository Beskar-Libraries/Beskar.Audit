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
using Beskar.Mqtt.Common.Interfaces;

namespace Beskar.Audit.Mqtt.Receivers;

/// <summary>
/// Distributed <see cref="IAuditLiveStream"/> backed by <see cref="IMqttClient"/>.
/// <see cref="Publish"/> enqueues records non-blockingly for asynchronous MQTT publishing, while
/// <see cref="SubscribeAsync"/> opens a live broker-filtered MQTT stream mapped to <see cref="AuditScopeKey"/> topics.
/// </summary>
public sealed class MqttAuditLiveStream : IAuditLiveStream, IAsyncDisposable
{
   private readonly IMqttClient _client;
   private readonly MqttAuditSink _sink;
   private readonly MqttAuditReceiverOptions _receiverOptions;
   private readonly byte[]? _verifyHmacKey;
   private readonly byte[] _verifySignatureHeaderUtf8;
   private readonly Channel<AuditRecord> _publishChannel;
   private readonly Task _publishWorker;
   private readonly Lock _flushGate = new();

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
      _sink = new MqttAuditSink(client, resolvedSinkOptions);
      _receiverOptions = receiverOptions ?? new MqttAuditReceiverOptions
      {
         TopicConvention = resolvedSinkOptions.TopicConvention,
         HmacSecret = resolvedSinkOptions.HmacSecret,
         SignatureHeaderName = resolvedSinkOptions.SignatureHeaderName
      };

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
      if (Volatile.Read(ref _disposed) != 0)
      {
         yield break;
      }

      var topicFilter = scopeFilter is { IsGlobal: false } scoped
         ? _receiverOptions.TopicConvention.BuildScopeFilter(scoped)
         : _receiverOptions.TopicConvention.BuildAllFilter();

      var decoded = new List<AuditRecord>(4);

      await foreach (var message in _client
         .SubscribeStream(topicFilter, _receiverOptions.QualityOfService, _receiverOptions.StreamOptions, ct)
         .ConfigureAwait(false))
      {
         if (_verifyHmacKey is not null)
         {
            if (!AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, _verifySignatureHeaderUtf8, out var sig))
            {
               _receiverOptions.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
                  message.Topic,
                  null,
                  MqttAuditRejectReason.MissingSignature,
                  "Incoming MQTT audit stream message is missing the required HMAC signature header."));
               continue;
            }

            if (!AuditMqttSignature.VerifySignature(message.Payload.Span, sig.Span, _verifyHmacKey))
            {
               _receiverOptions.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
                  message.Topic,
                  null,
                  MqttAuditRejectReason.InvalidSignature,
                  "Incoming MQTT audit stream message failed HMAC-SHA256 signature verification."));
               continue;
            }
         }

         decoded.Clear();
         AuditMqttWireCodec.TryDeserializePayload(message.Payload.Span, decoded, out var failedLines);

         if (decoded.Count == 0 || failedLines > 0)
         {
            _receiverOptions.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
               message.Topic,
               null,
               MqttAuditRejectReason.MalformedPayload,
               "Incoming MQTT audit stream message contained malformed JSON/NDJSON."));
         }

         for (var i = 0; i < decoded.Count; i++)
         {
            var record = decoded[i];

            if (scopeFilter.HasValue && !record.ScopeKey.Equals(scopeFilter.Value))
            {
               continue;
            }

            if (minSeverity.HasValue && record.Severity < minSeverity.Value)
            {
               continue;
            }

            if (_receiverOptions.Filter is not null && !_receiverOptions.Filter(record))
            {
               continue;
            }

            yield return record;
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

      _publishChannel.Writer.TryComplete();

      try
      {
         await _publishWorker.ConfigureAwait(false);
      }
      finally
      {
         _sink.Dispose();

         if (_verifyHmacKey is not null)
         {
            CryptographicOperations.ZeroMemory(_verifyHmacKey);
         }
      }
   }

   private async Task PublishLoopAsync()
   {
      await foreach (var record in _publishChannel.Reader.ReadAllAsync().ConfigureAwait(false))
      {
         try
         {
            await _sink.WriteAsync(record, CancellationToken.None).ConfigureAwait(false);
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
