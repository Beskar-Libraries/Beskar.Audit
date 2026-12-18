using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Example.Localization.Events;

[AuditTemplate("fr", "{ActorId} a promu {MemberId} au rôle {NewRole}")]
public readonly partial record struct RolePromotedEvent;
