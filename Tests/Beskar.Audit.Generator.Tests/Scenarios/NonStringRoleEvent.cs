using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("meta.roles.nonstring")]
public readonly partial record struct NonStringRoleEvent(
   [property: AuditScope("org")] Guid OrgId,
   [property: AuditActor] int ActorNumber,
   [property: AuditTarget] AuditRecordId TargetRecordId,
   [property: AuditSubject] AuditOperationId SubjectOpId);
