using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Mqtt.Common.Matching;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Mqtt.Server.Contexts;

namespace Beskar.Audit.Mqtt.Server;

/// <summary>
/// Broker-side ingestion bridge attached directly to <see cref="MqttServer.Events"/> (<c>OnPublishIntercept</c>).
/// Intercepts matching audit topics with zero loopback client overhead, verifies optional HMAC-SHA256 signatures,
/// and forwards decoded <see cref="AuditRecord"/> entries to a target <see cref="IAuditSink"/> or callback.
/// </summary>
public sealed class MqttServerAuditBridge : IDisposable
{
   private readonly IAuditSink? _targetSink;
   private readonly Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>? _recordHandler;
   private readonly MqttServerAuditOptions _options;
   private readonly string[] _topicFilters;
   private readonly byte[]? _hmacKey;
   private readonly byte[] _signatureHeaderUtf8;
   private readonly IDisposable _interceptRegistration;

   private long _totalMessagesIntercepted;
   private long _totalRecordsIngested;
   private long _totalRejectedMessages;
   private long _totalDecodeErrors;
   private long _totalSinkErrors;
   private int _disposed;

   /// <summary>Total number of broker PUBLISH messages matching configured audit topic filters.</summary>
   public long TotalMessagesIntercepted => Volatile.Read(ref _totalMessagesIntercepted);

   /// <summary>Total number of audit records successfully ingested into the target sink or handler.</summary>
   public long TotalRecordsIngested => Volatile.Read(ref _totalRecordsIngested);

   /// <summary>Total number of matching messages rejected for missing/invalid HMAC signature or malformed payload.</summary>
   public long TotalRejectedMessages => Volatile.Read(ref _totalRejectedMessages);

   /// <summary>Total number of malformed JSON/NDJSON lines encountered.</summary>
   public long TotalDecodeErrors => Volatile.Read(ref _totalDecodeErrors);

   /// <summary>Total number of target sink or handler exceptions encountered.</summary>
   public long TotalSinkErrors => Volatile.Read(ref _totalSinkErrors);

   /// <summary>Attaches a broker-side audit ingestion bridge forwarding matched records to <paramref name="targetSink"/>.</summary>
   public MqttServerAuditBridge(
      MqttServer server,
      IAuditSink targetSink,
      MqttServerAuditOptions? options = null)
      : this(server, targetSink ?? throw new ArgumentNullException(nameof(targetSink)), null, options)
   {
   }

   /// <summary>Attaches a broker-side audit ingestion bridge invoking <paramref name="recordHandler"/> for each matched record.</summary>
   public MqttServerAuditBridge(
      MqttServer server,
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> recordHandler,
      MqttServerAuditOptions? options = null)
      : this(server, null, recordHandler ?? throw new ArgumentNullException(nameof(recordHandler)), options)
   {
   }

   private MqttServerAuditBridge(
      MqttServer server,
      IAuditSink? targetSink,
      Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask>? recordHandler,
      MqttServerAuditOptions? options)
   {
      ArgumentNullException.ThrowIfNull(server);

      _targetSink = targetSink;
      _recordHandler = recordHandler;
      _options = options ?? new MqttServerAuditOptions();

      if (_options.TopicConvention is null)
      {
         throw new ArgumentException("TopicConvention must not be null.", nameof(options));
      }

      _topicFilters = _options.TopicFilters.Count == 0
         ? [_options.TopicConvention.BuildAllFilter()]
         : [.. _options.TopicFilters];

      var headerName = string.IsNullOrWhiteSpace(_options.SignatureHeaderName)
         ? AuditMqttHeaderNames.DefaultSignatureHeader
         : _options.SignatureHeaderName;

      _signatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);

      if (!string.IsNullOrEmpty(_options.HmacSecret))
      {
         _hmacKey = Encoding.UTF8.GetBytes(_options.HmacSecret);
      }

      _interceptRegistration = server.Events.OnPublishIntercept.Add(HandleInterceptAsync);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _interceptRegistration.Dispose();

      if (_hmacKey is not null)
      {
         CryptographicOperations.ZeroMemory(_hmacKey);
      }
   }

   private async ValueTask HandleInterceptAsync(MqttPublishInterceptContext context, CancellationToken ct)
   {
      if (context.IsBlocked || Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      var message = context.PublishMessage;

      if (!MatchesAnyFilter(message.Topic.AsSpan()))
      {
         return;
      }

      Interlocked.Increment(ref _totalMessagesIntercepted);

      var clientId = ResolveClientId(context);

      if (_hmacKey is not null)
      {
         if (!AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, _signatureHeaderUtf8, out var sig))
         {
            Reject(
               context,
               clientId,
               MqttAuditRejectReason.MissingSignature,
               PubAckReasonCode.NotAuthorized,
               "Broker intercepted audit message without required HMAC signature header.");
            return;
         }

         if (!AuditMqttSignature.VerifySignature(message.Payload.Span, sig.Span, _hmacKey))
         {
            Reject(
               context,
               clientId,
               MqttAuditRejectReason.InvalidSignature,
               PubAckReasonCode.NotAuthorized,
               "Broker intercepted audit message with invalid HMAC-SHA256 signature.");
            return;
         }
      }

      var decoded = new List<AuditRecord>(4);
      AuditMqttWireCodec.TryDeserializePayload(message.Payload.Span, decoded, out var failedLines);

      if (failedLines > 0)
      {
         Interlocked.Add(ref _totalDecodeErrors, failedLines);
      }

      if (decoded.Count == 0)
      {
         Reject(
            context,
            clientId,
            MqttAuditRejectReason.MalformedPayload,
            PubAckReasonCode.PayloadFormatInvalid,
            "Broker intercepted audit message with malformed JSON/NDJSON payload.");
         return;
      }

      if (failedLines > 0)
      {
         _options.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
            message.Topic,
            clientId,
            MqttAuditRejectReason.MalformedPayload,
            $"Batch contained {failedLines} malformed NDJSON line(s)."));
      }

      var accepted = ApplyFilter(decoded);

      if (accepted.Count > 0)
      {
         try
         {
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
                  clientId,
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
         catch (Exception ex) when (ex is not OperationCanceledException)
         {
            Interlocked.Increment(ref _totalSinkErrors);
            _options.OnSinkError?.Invoke(ex);

            if (_options.BlockOnSinkError)
            {
               context.Block((byte)PubAckReasonCode.UnspecifiedError);
            }

            return;
         }
      }

      if (_options.ConsumeMatchedMessages)
      {
         context.Block((byte)PubAckReasonCode.Success);
      }
   }

   private bool MatchesAnyFilter(ReadOnlySpan<char> topic)
   {
      for (var i = 0; i < _topicFilters.Length; i++)
      {
         if (MqttTopicMatcher.IsMatch(_topicFilters[i].AsSpan(), topic))
         {
            return true;
         }
      }

      return false;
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
      MqttPublishInterceptContext context,
      string? clientId,
      MqttAuditRejectReason reason,
      PubAckReasonCode reasonCode,
      string detail)
   {
      Interlocked.Increment(ref _totalRejectedMessages);

      if (_options.BlockInvalidMessages)
      {
         context.Block((byte)reasonCode);
      }

      _options.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
         context.PublishMessage.Topic,
         clientId,
         reason,
         detail));
   }

   private static string? ResolveClientId(MqttPublishInterceptContext context)
   {
      var bytes = context.Client.ClientIdUtf8Bytes;

      return bytes.IsEmpty ? null : Encoding.UTF8.GetString(bytes.Span);
   }
}
