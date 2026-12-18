using Beskar.Audit.Mqtt.Enums;

namespace Beskar.Audit.Mqtt.Models;

/// <summary>
/// Diagnostic event raised when an incoming MQTT audit message fails signature validation or JSON decoding.
/// </summary>
public sealed record MqttAuditMessageRejectedEvent(
   string Topic,
   string? ClientId,
   MqttAuditRejectReason Reason,
   string Detail);
