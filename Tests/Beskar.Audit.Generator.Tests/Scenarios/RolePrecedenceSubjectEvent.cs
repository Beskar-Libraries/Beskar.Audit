using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("meta.precedence.subject", Category = "fallback_cat", ScopeType = "event_scope")]
public readonly partial record struct RolePrecedenceSubjectEvent(
   [property: AuditScope("explicit_scope")] string ScopeVal,
   [property: AuditActor] string ActorVal,
   [property: AuditTarget] string TargetVal,
   [property: AuditSubject] string SubjectVal);
