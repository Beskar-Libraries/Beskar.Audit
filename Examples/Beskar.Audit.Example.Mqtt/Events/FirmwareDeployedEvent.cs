using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Mqtt.Events;

[AuditEvent(
   "device.firmware.deployed",
   Category = "fleet",
   Severity = AuditSeverity.Notice,
   Template = "{ActorId} deployed firmware {Version} to {DeviceId}")]
public readonly partial record struct FirmwareDeployedEvent(
   [property: AuditScope("fleet")] string FleetId,
   [property: AuditActor] string ActorId,
   [property: AuditTarget] string DeviceId,
   string Version);
