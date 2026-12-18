using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Mqtt.Common.Interfaces;

namespace Beskar.Audit.Mqtt.Receivers;

/// <summary>
/// Ergonomic <see cref="IMqttClient"/> extension members for streaming and receiving
/// <see cref="AuditRecord"/> messages over Beskar.Mqtt.
/// </summary>
public static class MqttAuditClientExtensions
{
   extension(IMqttClient client)
   {
      /// <summary>
      /// Subscribes to <paramref name="topicFilter"/> (or the default convention wildcard when <c>null</c>)
      /// and yields decoded <see cref="AuditRecord"/> entries from both single JSON and NDJSON batch payloads.
      /// Breaking out of the <c>await foreach</c> loop automatically unsubscribes.
      /// </summary>
      public async IAsyncEnumerable<AuditRecord> SubscribeAuditStreamAsync(
         string? topicFilter = null,
         MqttAuditReceiverOptions? options = null,
         AuditScopeKey? scopeFilter = null,
         AuditSeverity? minSeverity = null,
         [EnumeratorCancellation] CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(client);

         var resolved = options ?? new MqttAuditReceiverOptions();
         var effectiveFilter = !string.IsNullOrWhiteSpace(topicFilter)
            ? topicFilter
            : scopeFilter is { IsGlobal: false } scoped
               ? resolved.TopicConvention.BuildScopeFilter(scoped)
               : resolved.TopicConvention.BuildAllFilter();

         var headerName = string.IsNullOrWhiteSpace(resolved.SignatureHeaderName)
            ? AuditMqttHeaderNames.DefaultSignatureHeader
            : resolved.SignatureHeaderName;

         var signatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);
         var hmacKey = !string.IsNullOrEmpty(resolved.HmacSecret)
            ? Encoding.UTF8.GetBytes(resolved.HmacSecret)
            : null;

         var decoded = new List<AuditRecord>(4);

         try
         {
            await foreach (var message in client
               .SubscribeStream(effectiveFilter, resolved.QualityOfService, resolved.StreamOptions, ct)
               .ConfigureAwait(false))
            {
               if (hmacKey is not null)
               {
                  if (!AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, signatureHeaderUtf8, out var sig))
                  {
                     resolved.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
                        message.Topic,
                        null,
                        MqttAuditRejectReason.MissingSignature,
                        "Incoming MQTT audit stream message is missing the required HMAC signature header."));
                     continue;
                  }

                  if (!AuditMqttSignature.VerifySignature(message.Payload.Span, sig.Span, hmacKey))
                  {
                     resolved.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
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
                  resolved.OnRejectedMessage?.Invoke(new MqttAuditMessageRejectedEvent(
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

                  if (resolved.Filter is not null && !resolved.Filter(record))
                  {
                     continue;
                  }

                  yield return record;
               }
            }
         }
         finally
         {
            if (hmacKey is not null)
            {
               CryptographicOperations.ZeroMemory(hmacKey);
            }
         }
      }

      /// <summary>
      /// Creates and immediately starts an <see cref="MqttAuditClientReceiver"/> forwarding received
      /// audit records into <paramref name="targetSink"/>.
      /// </summary>
      public async ValueTask<MqttAuditClientReceiver> StartAuditReceiverAsync(
         IAuditSink targetSink,
         MqttAuditReceiverOptions? options = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(client);
         ArgumentNullException.ThrowIfNull(targetSink);

         var receiver = new MqttAuditClientReceiver(client, targetSink, options);
         await receiver.StartAsync(ct).ConfigureAwait(false);

         return receiver;
      }

      /// <summary>
      /// Creates and immediately starts an <see cref="MqttAuditClientReceiver"/> invoking
      /// <paramref name="recordHandler"/> for each received audit record.
      /// </summary>
      public async ValueTask<MqttAuditClientReceiver> StartAuditReceiverAsync(
         Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> recordHandler,
         MqttAuditReceiverOptions? options = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(client);
         ArgumentNullException.ThrowIfNull(recordHandler);

         var receiver = new MqttAuditClientReceiver(client, recordHandler, options);
         await receiver.StartAsync(ct).ConfigureAwait(false);

         return receiver;
      }
   }
}
