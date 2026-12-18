using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Models;

/// <summary>
/// Transport metadata accompanying an <see cref="Contracts.Models.AuditRecord"/> received over MQTT.
/// </summary>
public sealed record MqttAuditReceiveMetadata(
   string Topic,
   string? ClientId,
   QualityOfServiceType QualityOfService,
   bool Retain,
   string? ContentType,
   int BatchSize);
