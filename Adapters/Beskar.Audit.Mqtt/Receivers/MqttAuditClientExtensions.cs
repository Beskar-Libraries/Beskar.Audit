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
using Beskar.Mqtt.Common.Handlers.Contexts;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Collections;

namespace Beskar.Audit.Mqtt.Receivers;

/// <summary>
/// Ergonomic <see cref="IMqttClient"/> extension members for streaming and receiving
/// <see cref="AuditRecord"/> messages over Beskar.Mqtt.
/// </summary>
public static class MqttAuditClientExtensions
{
   private const int DefaultSubscriptionChannelCapacity = 1024;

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
         var headerName = string.IsNullOrWhiteSpace(resolved.SignatureHeaderName)
            ? AuditMqttHeaderNames.DefaultSignatureHeader
            : resolved.SignatureHeaderName;

         var signatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);
         var hmacKey = !string.IsNullOrEmpty(resolved.HmacSecret)
            ? Encoding.UTF8.GetBytes(resolved.HmacSecret)
            : null;

         try
         {
            if (string.IsNullOrWhiteSpace(topicFilter) && scopeFilter is { IsGlobal: false } scoped)
            {
               await foreach (var record in SubscribeScopedStreamAsync(
                  client,
                  resolved,
                  scoped,
                  minSeverity,
                  signatureHeaderUtf8,
                  hmacKey,
                  ct).ConfigureAwait(false))
               {
                  yield return record;
               }

               yield break;
            }

            var effectiveFilter = !string.IsNullOrWhiteSpace(topicFilter)
               ? topicFilter
               : resolved.TopicConvention.BuildAllFilter();

            var decoded = new List<AuditRecord>(4);

            await foreach (var message in client
               .SubscribeStream(effectiveFilter, resolved.QualityOfService, resolved.StreamOptions, ct)
               .ConfigureAwait(false))
            {
               if (!TryDecodeValidatedMessage(message.Topic, message.Payload.Span, message.UserProperties, resolved, signatureHeaderUtf8, hmacKey, decoded))
               {
                  continue;
               }

               for (var i = 0; i < decoded.Count; i++)
               {
                  var record = decoded[i];

                  if (!MatchesFilters(record, resolved, scopeFilter, minSeverity))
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

   private static async IAsyncEnumerable<AuditRecord> SubscribeScopedStreamAsync(
      IMqttClient client,
      MqttAuditReceiverOptions resolved,
      AuditScopeKey scoped,
      AuditSeverity? minSeverity,
      byte[] signatureHeaderUtf8,
      byte[]? hmacKey,
      [EnumeratorCancellation] CancellationToken ct)
   {
      var channel = Channel.CreateBounded<AuditRecord>(
         new BoundedChannelOptions(DefaultSubscriptionChannelCapacity)
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
         });

      var scopeTopicFilter = resolved.TopicConvention.BuildScopeFilter(scoped);
      var batchTopicFilter = resolved.TopicConvention.BatchTopic;

      IAsyncDisposable? batchSubscription = null;
      IAsyncDisposable? scopeSubscription = null;

      try
      {
         async ValueTask HandleIncomingAsync(MessageReceiveContext context, CancellationToken handlerToken)
         {
            if (ct.IsCancellationRequested)
            {
               return;
            }

            var decoded = new List<AuditRecord>(4);

            if (!TryDecodeValidatedMessage(context.Message.Topic, context.Message.Payload.Span, context.Message.UserProperties, resolved, signatureHeaderUtf8, hmacKey, decoded))
            {
               return;
            }

            for (var i = 0; i < decoded.Count; i++)
            {
               var record = decoded[i];

               if (!MatchesFilters(record, resolved, scoped, minSeverity))
               {
                  continue;
               }

               try
               {
                  await channel.Writer.WriteAsync(record, ct).ConfigureAwait(false);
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

         batchSubscription = await client
            .SubscribeTopicAsync(batchTopicFilter, HandleIncomingAsync, resolved.QualityOfService, ct)
            .ConfigureAwait(false);

         scopeSubscription = await client
            .SubscribeTopicAsync(scopeTopicFilter, HandleIncomingAsync, resolved.QualityOfService, ct)
            .ConfigureAwait(false);

         await foreach (var record in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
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

   private static bool TryDecodeValidatedMessage(
      string topic,
      ReadOnlySpan<byte> payload,
      UserPropertyCollection userProperties,
      MqttAuditReceiverOptions resolved,
      byte[] signatureHeaderUtf8,
      byte[]? hmacKey,
      List<AuditRecord> decoded)
   {
      if (hmacKey is not null)
      {
         if (!AuditMqttSignature.TryGetUserPropertyValue(
            userProperties,
            signatureHeaderUtf8,
            out var sig,
            out var isDuplicateSignature))
         {
            NotifyRejected(
               resolved.OnRejectedMessage,
               topic,
               isDuplicateSignature ? MqttAuditRejectReason.InvalidSignature : MqttAuditRejectReason.MissingSignature,
               isDuplicateSignature
                  ? "Incoming MQTT audit stream message contained duplicate HMAC signature headers."
                  : "Incoming MQTT audit stream message is missing the required HMAC signature header.");
            return false;
         }

         if (!AuditMqttSignature.VerifySignature(topic.AsSpan(), payload, sig.Span, hmacKey))
         {
            NotifyRejected(
               resolved.OnRejectedMessage,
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
            resolved.OnRejectedMessage,
            topic,
            MqttAuditRejectReason.MalformedPayload,
            "Incoming MQTT audit stream message contained malformed JSON/NDJSON.");
         return false;
      }

      return true;
   }

   private static void NotifyRejected(
      Action<MqttAuditMessageRejectedEvent>? callback,
      string topic,
      MqttAuditRejectReason reason,
      string detail)
   {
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
         // User callback exceptions must not interrupt audit stream processing.
      }
   }

   private static bool MatchesFilters(
      AuditRecord record,
      MqttAuditReceiverOptions resolved,
      AuditScopeKey? scopeFilter,
      AuditSeverity? minSeverity)
   {
      if (scopeFilter.HasValue && !record.ScopeKey.Equals(scopeFilter.Value))
      {
         return false;
      }

      if (minSeverity.HasValue && record.Severity < minSeverity.Value)
      {
         return false;
      }

      if (resolved.Filter is not null && !resolved.Filter(record))
      {
         return false;
      }

      return true;
   }
}
