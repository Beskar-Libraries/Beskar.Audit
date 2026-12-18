using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Mqtt.Common.Options;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Options;

/// <summary>
/// Configuration controlling topic subscriptions, QoS, HMAC-SHA256 signature validation,
/// record filtering, and error handling for MQTT audit client receivers and live streams.
/// </summary>
public sealed class MqttAuditReceiverOptions
{
   /// <summary>Topic convention used to build the default wildcard filter when <see cref="TopicFilters"/> is empty.</summary>
   public AuditMqttTopicConvention TopicConvention { get; set; } = AuditMqttTopicConvention.Default;

   /// <summary>
   /// Explicit MQTT topic filters to subscribe to. When empty, defaults to <c>TopicConvention.BuildAllFilter()</c>.
   /// </summary>
   public List<string> TopicFilters { get; } = [];

   /// <summary>Requested MQTT Quality of Service level for subscriptions (default: <see cref="QualityOfServiceType.AtLeastOnce"/>).</summary>
   public QualityOfServiceType QualityOfService { get; set; } = QualityOfServiceType.AtLeastOnce;

   /// <summary>Optional bounded channel options used by streaming subscriptions.</summary>
   public StreamSubscriptionOptions? StreamOptions { get; set; }

   /// <summary>
   /// Optional shared secret enforcing constant-time HMAC-SHA256 verification on incoming MQTT 5.0 payloads.
   /// When set, unsigned or forged messages are rejected fail-closed.
   /// </summary>
   public string? HmacSecret { get; set; }

   /// <summary>MQTT 5.0 user-property name carrying the HMAC signature (default: <c>x-beskar-signature</c>).</summary>
   public string SignatureHeaderName { get; set; } = AuditMqttHeaderNames.DefaultSignatureHeader;

   /// <summary>Optional predicate filtering decoded <see cref="AuditRecord"/> instances before delivery.</summary>
   public Func<AuditRecord, bool>? Filter { get; set; }

   /// <summary>
   /// When <c>true</c>, responds with an error MQTT 5.0 reason code (<c>NotAuthorized</c>, <c>PayloadFormatInvalid</c>,
   /// or <c>UnspecifiedError</c>) on QoS 1/2 acknowledgments when validation or sink persistence fails.
   /// </summary>
   public bool FailAckOnError { get; set; }

   /// <summary>Optional callback invoked whenever an incoming MQTT message fails signature verification or decoding.</summary>
   public Action<MqttAuditMessageRejectedEvent>? OnRejectedMessage { get; set; }

   /// <summary>Optional callback invoked when forwarding decoded records to the target sink throws an exception.</summary>
   public Action<Exception>? OnSinkError { get; set; }
}
