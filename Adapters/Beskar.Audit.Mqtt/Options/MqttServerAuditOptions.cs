using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Topics;

namespace Beskar.Audit.Mqtt.Options;

/// <summary>
/// Configuration controlling broker-side audit ingestion via <c>MqttServer.Events.OnPublishIntercept</c>.
/// </summary>
public sealed class MqttServerAuditOptions
{
   /// <summary>Topic convention used to build the default wildcard filter when <see cref="TopicFilters"/> is empty.</summary>
   public AuditMqttTopicConvention TopicConvention { get; set; } = AuditMqttTopicConvention.Default;

   /// <summary>
   /// MQTT topic filters intercepted by the server bridge. Non-matching broker traffic passes through untouched.
   /// When empty, defaults to <c>TopicConvention.BuildAllFilter()</c>.
   /// </summary>
   public List<string> TopicFilters { get; } = [];

   /// <summary>
   /// Optional shared secret enforcing constant-time HMAC-SHA256 verification on matching incoming publishes.
   /// </summary>
   public string? HmacSecret { get; set; }

   /// <summary>MQTT 5.0 user-property name carrying the HMAC signature (default: <c>x-beskar-signature</c>).</summary>
   public string SignatureHeaderName { get; set; } = AuditMqttHeaderNames.DefaultSignatureHeader;

   /// <summary>Optional predicate filtering decoded <see cref="AuditRecord"/> instances before writing to the target sink.</summary>
   public Func<AuditRecord, bool>? Filter { get; set; }

   /// <summary>
   /// When <c>false</c> (default wiretap mode), ingested audit messages continue routing to subscribed MQTT clients.
   /// When <c>true</c> (consume mode), matched audit messages are absorbed at the broker without fanning out to subscribers.
   /// </summary>
   public bool ConsumeMatchedMessages { get; set; }

   /// <summary>
   /// When <c>true</c> (default), blocks incoming messages that fail HMAC verification or payload decoding
   /// with <c>NotAuthorized</c> / <c>PayloadFormatInvalid</c> before subscribers receive them.
   /// </summary>
   public bool BlockInvalidMessages { get; set; } = true;

   /// <summary>
   /// When <c>true</c> (default), blocks the publish with <c>UnspecifiedError</c> if writing to the target sink fails,
   /// enabling QoS 1/2 publishers to retry or spill to WAL.
   /// </summary>
   public bool BlockOnSinkError { get; set; } = true;

   /// <summary>Optional callback invoked whenever an intercepted audit message fails signature validation or decoding.</summary>
   public Action<MqttAuditMessageRejectedEvent>? OnRejectedMessage { get; set; }

   /// <summary>Optional callback invoked when writing decoded records to the target sink throws an exception.</summary>
   public Action<Exception>? OnSinkError { get; set; }
}
