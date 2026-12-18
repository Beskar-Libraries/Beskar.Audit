using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.SecurityOps.Events;

[AuditEvent(
   "iam.permission.granted",
   Category = "security",
   Severity = AuditSeverity.Notice,
   Template = "{ActorId} granted {Permission} to {TargetUserId}")]
public readonly partial record struct PermissionGrantedEvent(
   [property: AuditScope("tenant")] string TenantId,
   [property: AuditActor] string ActorId,
   [property: AuditTarget] string TargetUserId,
   string Permission);
