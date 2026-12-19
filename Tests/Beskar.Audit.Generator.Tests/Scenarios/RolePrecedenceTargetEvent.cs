using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("meta.precedence.target", Category = "fallback_cat", ScopeType = "event_scope")]
public readonly partial record struct RolePrecedenceTargetEvent(
   [property: AuditScope] string ScopeVal,
   [property: AuditActor] string ActorVal,
   [property: AuditTarget] string TargetVal);
