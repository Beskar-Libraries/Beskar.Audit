using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.SecurityOps.Events;

[AuditEvent(
   "auth.login.failed",
   Category = "auth",
   Severity = AuditSeverity.Warning,
   Template = "Failed login for {AccountHandle} ({Reason})")]
public readonly partial record struct LoginFailedEvent(
   [property: AuditScope("tenant")] string TenantId,
   [property: AuditTarget] string AccountHandle,
   string Reason);
