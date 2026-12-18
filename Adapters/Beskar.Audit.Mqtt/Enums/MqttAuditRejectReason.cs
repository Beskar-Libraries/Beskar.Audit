using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Mqtt.Enums;

/// <summary>
/// Reason why an incoming MQTT audit message was rejected before reaching the target sink.
/// </summary>
[FastEnum]
public enum MqttAuditRejectReason : byte
{
   /// <summary>Signature verification is enabled, but the MQTT message did not carry a signature header.</summary>
   MissingSignature = 0,

   /// <summary>The MQTT message carried an invalid or forged HMAC-SHA256 signature.</summary>
   InvalidSignature = 1,

   /// <summary>The payload was empty or contained malformed audit JSON/NDJSON.</summary>
   MalformedPayload = 2
}
