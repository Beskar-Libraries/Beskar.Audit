using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Localization.Events;

[AuditEvent(
   "team.role.promoted",
   Category = "team",
   Severity = AuditSeverity.Info,
   Template = "{ActorId} promoted {MemberId} to {NewRole}")]
[AuditTemplate("de", "{ActorId} hat {MemberId} zur Rolle {NewRole} befördert")]
public readonly partial record struct RolePromotedEvent(
   [property: AuditScope("store")] string StoreId,
   [property: AuditActor, AuditEntity("user")] string ActorId,
   [property: AuditTarget, AuditEntity("user")] string MemberId,
   string NewRole);
