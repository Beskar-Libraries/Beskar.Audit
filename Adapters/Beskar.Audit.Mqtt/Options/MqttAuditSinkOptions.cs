using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Topics;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Options;

/// <summary>
/// Configuration controlling topic routing, QoS, batching, MQTT 5.0 metadata headers,
/// and optional HMAC-SHA256 payload signing for <see cref="Sinks.MqttAuditSink"/>.
/// </summary>
public sealed class MqttAuditSinkOptions
{
   /// <summary>Topic formatting convention used when <see cref="TopicSelector"/> is <c>null</c>.</summary>
   public AuditMqttTopicConvention TopicConvention { get; set; } = AuditMqttTopicConvention.Default;

   /// <summary>Optional custom per-record MQTT topic selector overriding <see cref="TopicConvention"/>.</summary>
   public Func<AuditRecord, string>? TopicSelector { get; set; }

   /// <summary>MQTT Quality of Service level applied to outgoing audit messages (default: <see cref="QualityOfServiceType.AtLeastOnce"/>).</summary>
   public QualityOfServiceType QualityOfService { get; set; } = QualityOfServiceType.AtLeastOnce;

   /// <summary>Whether published audit messages should set the MQTT retain flag (default: <c>false</c>).</summary>
   public bool Retain { get; set; }

   /// <summary>Controls whether <c>WriteBatchAsync</c> publishes one message per record or packs a single NDJSON message.</summary>
   public AuditMqttBatchMode BatchMode { get; set; } = AuditMqttBatchMode.PerRecord;

   /// <summary>Optional MQTT 5.0 message expiry interval in seconds.</summary>
   public uint? MessageExpiryIntervalSeconds { get; set; }

   /// <summary>
   /// When <c>true</c> (default), attaches lightweight MQTT 5.0 metadata user properties
   /// (<c>audit.id</c>, <c>audit.code</c>, <c>audit.severity</c>, <c>audit.category</c>, <c>audit.scope</c>, <c>audit.trace_id</c>)
   /// along with <c>ContentType</c> and <c>PayloadFormat.CharacterData</c>.
   /// </summary>
   public bool IncludeMetadataUserProperties { get; set; } = true;

   /// <summary>
   /// Optional shared secret used to sign outgoing MQTT payloads with HMAC-SHA256
   /// via an MQTT 5.0 user property (requires <c>MqttProtocolVersion.V50</c>).
   /// </summary>
   public string? HmacSecret { get; set; }

   /// <summary>MQTT 5.0 user-property name carrying the HMAC signature (default: <c>x-beskar-signature</c>).</summary>
   public string SignatureHeaderName { get; set; } = AuditMqttHeaderNames.DefaultSignatureHeader;

   /// <summary>
   /// When <c>true</c> (default), throws when the broker rejects or fails a publish so resilience wrappers can retry or spill to WAL.
   /// When <c>false</c>, invokes <see cref="OnPublishError"/> and continues.
   /// </summary>
   public bool ThrowOnPublishFailure { get; set; } = true;

   /// <summary>Optional callback invoked with the target topic and exception when publishing fails.</summary>
   public Action<string, Exception>? OnPublishError { get; set; }
}
