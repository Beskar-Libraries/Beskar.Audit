using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.readonly.struct", Template = "Struct {ActorId} -> {Count}")]
[AuditTemplate("de", "Struktur {ActorId} -> {Count}")]
public readonly partial struct ReadonlyStructEvent
{
   [AuditActor]
   public string ActorId { get; init; }

   public int Count { get; init; }
}
