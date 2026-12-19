using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("meta.precedence.actor", Category = "cat_scope")]
public readonly partial record struct RolePrecedenceActorEvent(
   [property: AuditScope] string ScopeVal,
   [property: AuditActor] string ActorVal,
   [property: AuditTarget, AuditPersonalData] string ProtectedTarget);
