using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.derived.event", Template = "{ActorId} -> {DerivedNote}")]
[AuditTemplate("de", "{ActorId} -> DE {DerivedNote}")]
public sealed partial class DerivedAuditEvent : BaseAuditEvent
{
   [AuditTarget]
   public string TargetId { get; init; } = string.Empty;

   public string DerivedNote { get; init; } = string.Empty;
}
