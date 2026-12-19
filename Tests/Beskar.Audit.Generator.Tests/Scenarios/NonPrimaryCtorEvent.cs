using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.nonprimary.ctor", Template = "Ctor {ActorId} {Code}")]
[AuditTemplate("de", "CtorDE {ActorId} {Code}")]
public sealed partial class NonPrimaryCtorEvent
{
   [AuditActor]
   public string ActorId { get; }

   public int Code { get; }

   public NonPrimaryCtorEvent(string actorId, int code)
   {
      ActorId = actorId;
      Code = code;
   }
}
