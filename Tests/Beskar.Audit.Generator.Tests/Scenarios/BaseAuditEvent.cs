using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public class BaseAuditEvent
{
   [AuditActor]
   public string ActorId { get; init; } = string.Empty;

   public string BaseTag { get; init; } = string.Empty;
}
