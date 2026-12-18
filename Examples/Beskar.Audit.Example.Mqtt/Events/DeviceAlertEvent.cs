using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Mqtt.Events;

[AuditEvent(
   "device.alert.raised",
   Category = "security",
   Severity = AuditSeverity.Critical,
   Template = "{ActorId} raised {AlertKind} on {DeviceId}: {Summary}")]
public readonly partial record struct DeviceAlertEvent(
   [property: AuditScope("fleet")] string FleetId,
   [property: AuditActor] string ActorId,
   [property: AuditTarget] string DeviceId,
   string AlertKind,
   string Summary);
