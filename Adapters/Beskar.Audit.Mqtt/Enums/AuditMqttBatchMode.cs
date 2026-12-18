using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Mqtt.Enums;

/// <summary>
/// Controls how <see cref="Sinks.MqttAuditSink"/> publishes batches of audit records over MQTT.
/// </summary>
[FastEnum]
public enum AuditMqttBatchMode : byte
{
   /// <summary>Publishes each record individually to its own hierarchical topic, preserving wildcard routing.</summary>
   PerRecord = 0,

   /// <summary>Packs the entire batch into one NDJSON MQTT message published to the batch topic.</summary>
   SingleNdjsonMessage = 1
}
