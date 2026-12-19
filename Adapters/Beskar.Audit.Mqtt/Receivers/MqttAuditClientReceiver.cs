using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Mqtt.Common.Handlers.Contexts;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Receivers;

/// <summary>
/// Subscribes an <see cref="IMqttClient"/> to audit topic filters (with automatic re-subscription on reconnect),
/// verifies optional topic-bound HMAC-SHA256 signatures, decodes single JSON and NDJSON batch payloads, and forwards
/// <see cref="AuditRecord"/> entries to a target <see cref="IAuditSink"/> or custom callback.
/// </summary>
public sealed class MqttAuditClientReceiver : IAsyncDisposable
{
   private readonly IMqttClient _client;
   private readonly IAuditSink? _targetSink;
   private readonly Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>? _recordHandler;
   private readonly MqttAuditReceiverOptions _options;
   private readonly byte[]? _hmacKey;
   private readonly byte[] _signatureHeaderUtf8;
   private readonly Lock _stateLock = new();
   private readonly Lock _keyLock = new();
   private readonly List<IAsyncDisposable> _subscriptions = [];

   private long _totalMessagesReceived;
   private long _totalRecordsIngested;
   private long _totalRejectedMessages;
   private long _totalDecodeErrors;
   private long _totalSinkErrors;
   private long _stateGeneration;
   private bool _started;
   private int _disposed;

   /// <summary>Total number of MQTT messages delivered to this receiver.</summary>
   public long TotalMessagesReceived => Volatile.Read(ref _totalMessagesReceived);

   /// <summary>Total number of decoded audit records accepted and forwarded.</summary>
   public long TotalRecordsIngested => Volatile.Read(ref _totalRecordsIngested);

   /// <summary>Total number of MQTT messages rejected due to missing/invalid HMAC signatures or malformed payloads.</summary>
   public long TotalRejectedMessages => Volatile.Read(ref _totalRejectedMessages);

   /// <summary>Total number of individual malformed JSON/NDJSON lines encountered.</summary>
   public long TotalDecodeErrors => Volatile.Read(ref _totalDecodeErrors);

   /// <summary>Total number of target sink or handler exceptions encountered.</summary>
   public long TotalSinkErrors => Volatile.Read(ref _totalSinkErrors);

   /// <summary>Gets whether the receiver currently holds active MQTT subscriptions.</summary>
   public bool IsRunning
   {
      get
      {
         using (_stateLock.EnterScope())
         {
            return _started && Volatile.Read(ref _disposed) == 0;
         }
      }
   }

   /// <summary>Creates a receiver forwarding decoded audit records to <paramref name="targetSink"/>.</summary>
   public MqttAuditClientReceiver(
      IMqttClient client,
      IAuditSink targetSink,
      MqttAuditReceiverOptions? options = null)
      : this(client, targetSink ?? throw new ArgumentNullException(nameof(targetSink)), null, options)
   {
   }

   /// <summary>Creates a receiver invoking <paramref name="recordHandler"/> for each decoded audit record.</summary>
   public MqttAuditClientReceiver(
      IMqttClient client,
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> recordHandler,
      MqttAuditReceiverOptions? options = null)
      : this(client, null, recordHandler ?? throw new ArgumentNullException(nameof(recordHandler)), options)
   {
   }

   private MqttAuditClientReceiver(
      IMqttClient client,
      IAuditSink? targetSink,
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>? recordHandler,
      MqttAuditReceiverOptions? options)
   {
      _client = client ?? throw new ArgumentNullException(nameof(client));
      _targetSink = targetSink;
      _recordHandler = recordHandler;
      _options = options ?? new MqttAuditReceiverOptions();

      if (_options.TopicConvention is null)
      {
         throw new ArgumentException("TopicConvention must not be null.", nameof(options));
      }

      var headerName = string.IsNullOrWhiteSpace(_options.SignatureHeaderName)
         ? AuditMqttHeaderNames.DefaultSignatureHeader
         : _options.SignatureHeaderName;

      _signatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);

      if (!string.IsNullOrEmpty(_options.HmacSecret))
      {
         _hmacKey = Encoding.UTF8.GetBytes(_options.HmacSecret);
      }
   }

   /// <summary>Subscribes to all configured topic filters and begins ingesting incoming audit records.</summary>
   public async ValueTask StartAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      long startGeneration;

      using (_stateLock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

         if (_started)
         {
            return;
         }

         _started = true;
         startGeneration = ++_stateGeneration;
      }

      var filters = ResolveTopicFilters();
      var acquired = new List<IAsyncDisposable>(filters.Length);

      try
      {
         for (var i = 0; i < filters.Length; i++)
         {
            var token = await _client
               .SubscribeTopicAsync(filters[i], HandleMessageAsync, _options.QualityOfService, ct)
               .ConfigureAwait(false);

            acquired.Add(token);
         }

         var shouldDisposeAcquired = false;

         using (_stateLock.EnterScope())
         {
            if (Volatile.Read(ref _disposed) != 0 || !_started || _stateGeneration != startGeneration)
            {
               shouldDisposeAcquired = true;
            }
            else
            {
               _subscriptions.AddRange(acquired);
            }
         }

         if (shouldDisposeAcquired)
         {
            await DisposeTokensAsync(acquired).ConfigureAwait(false);
         }
      }
      catch
      {
         await DisposeTokensAsync(acquired).ConfigureAwait(false);

         using (_stateLock.EnterScope())
         {
            if (_stateGeneration == startGeneration)
            {
               _started = false;
            }
         }

         throw;
      }
   }

   /// <summary>Unsubscribes from all active MQTT audit topic filters.</summary>
   public async ValueTask StopAsync()
   {
      IAsyncDisposable[] tokens;

      using (_stateLock.EnterScope())
      {
         if (!_started && _subscriptions.Count == 0)
         {
            return;
         }

         tokens = [.. _subscriptions];
         _subscriptions.Clear();
         _started = false;
         _stateGeneration++;
      }

      await DisposeTokensAsync(tokens).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      await StopAsync().ConfigureAwait(false);

      using (_keyLock.EnterScope())
      {
         if (_hmacKey is not null)
         {
            CryptographicOperations.ZeroMemory(_hmacKey);
         }
      }
   }

   private string[] ResolveTopicFilters()
   {
      if (_options.TopicFilters.Count == 0)
      {
         return [_options.TopicConvention.BuildAllFilter()];
      }

      return [.. _options.TopicFilters];
   }

   private async ValueTask HandleMessageAsync(MessageReceiveContext context, CancellationToken ct)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      Interlocked.Increment(ref _totalMessagesReceived);

      var message = context.Message;

      if (_hmacKey is not null)
      {
         if (!AuditMqttSignature.TryGetUserPropertyValue(
            message.UserProperties,
            _signatureHeaderUtf8,
            out var signatureBytes,
            out var isDuplicateSignature))
         {
            Reject(
               context,
               isDuplicateSignature ? MqttAuditRejectReason.InvalidSignature : MqttAuditRejectReason.MissingSignature,
               PubAckReasonCode.NotAuthorized,
               isDuplicateSignature
                  ? "Incoming MQTT audit message contained duplicate HMAC signature headers."
                  : "Incoming MQTT audit message is missing the required HMAC signature header.");
            return;
         }

         bool signatureValid;

         using (_keyLock.EnterScope())
         {
            if (Volatile.Read(ref _disposed) != 0)
            {
               return;
            }

            signatureValid = AuditMqttSignature.VerifySignature(
               message.Topic.AsSpan(),
               message.Payload.Span,
               signatureBytes.Span,
               _hmacKey);
         }

         if (!signatureValid)
         {
            Reject(
               context,
               MqttAuditRejectReason.InvalidSignature,
               PubAckReasonCode.NotAuthorized,
               "Incoming MQTT audit message failed HMAC-SHA256 signature verification.");
            return;
         }
      }

      var decoded = new List<AuditRecord>(4);
      var allValid = AuditMqttWireCodec.TryDeserializePayload(message.Payload.Span, decoded, out var failedLines);

      if (failedLines > 0)
      {
         Interlocked.Add(ref _totalDecodeErrors, failedLines);
      }

      if (!allValid || decoded.Count == 0)
      {
         var detail = failedLines > 0
            ? string.Create(CultureInfo.InvariantCulture, $"Incoming MQTT audit payload contained {failedLines} malformed JSON/NDJSON line(s).")
            : "Incoming MQTT audit payload did not contain any valid Beskar.Audit JSON records.";

         Reject(
            context,
            MqttAuditRejectReason.MalformedPayload,
            PubAckReasonCode.PayloadFormatInvalid,
            detail);
         return;
      }

      try
      {
         var accepted = ApplyFilter(decoded);

         if (accepted.Count == 0)
         {
            return;
         }

         if (_targetSink is not null)
         {
            if (accepted.Count == 1)
            {
               await _targetSink.WriteAsync(accepted[0], ct).ConfigureAwait(false);
            }
            else
            {
               await _targetSink.WriteBatchAsync(accepted, ct).ConfigureAwait(false);
            }
         }
         else if (_recordHandler is not null)
         {
            var metadata = new MqttAuditReceiveMetadata(
               message.Topic,
               context.ClientId,
               message.QualityOfService,
               message.Retain,
               message.ContentType,
               accepted.Count);

            for (var i = 0; i < accepted.Count; i++)
            {
               await _recordHandler(accepted[i], metadata, ct).ConfigureAwait(false);
            }
         }

         Interlocked.Add(ref _totalRecordsIngested, accepted.Count);
      }
      catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
      {
         Interlocked.Increment(ref _totalSinkErrors);

         if (_options.FailAckOnError)
         {
            context.ReasonCode = PubAckReasonCode.UnspecifiedError;
         }

         InvokeCallbackSafely(_options.OnSinkError, ex);
      }
   }

   private List<AuditRecord> ApplyFilter(List<AuditRecord> decoded)
   {
      if (_options.Filter is null)
      {
         return decoded;
      }

      var filtered = new List<AuditRecord>(decoded.Count);

      for (var i = 0; i < decoded.Count; i++)
      {
         if (_options.Filter(decoded[i]))
         {
            filtered.Add(decoded[i]);
         }
      }

      return filtered;
   }

   private void Reject(
      MessageReceiveContext context,
      MqttAuditRejectReason reason,
      PubAckReasonCode reasonCode,
      string detail)
   {
      Interlocked.Increment(ref _totalRejectedMessages);

      if (_options.FailAckOnError)
      {
         context.ReasonCode = reasonCode;
      }

      InvokeCallbackSafely(
         _options.OnRejectedMessage,
         new MqttAuditMessageRejectedEvent(context.Message.Topic, context.ClientId, reason, detail));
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
         // User callback exceptions must not override MQTT acknowledgement handling.
      }
   }

   private static async ValueTask DisposeTokensAsync(IReadOnlyList<IAsyncDisposable> tokens)
   {
      for (var i = 0; i < tokens.Count; i++)
      {
         await tokens[i].DisposeAsync().ConfigureAwait(false);
      }
   }
}
