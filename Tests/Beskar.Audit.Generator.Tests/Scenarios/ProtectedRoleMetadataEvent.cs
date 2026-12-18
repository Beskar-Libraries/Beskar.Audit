using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.protected.role", Template = "Actor {ActorEmail}")]
[AuditTemplate("de", "Akteur {ActorEmail}")]
public readonly partial record struct ProtectedRoleMetadataEvent(
   [property: AuditActor, AuditHash] string ActorEmail);
