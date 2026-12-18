using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.ResiliencePipeline.Events;

[AuditEvent(
   "firewall.ip.blocked",
   Category = "security",
   Severity = AuditSeverity.Warning,
   Template = "Blocked suspicious traffic via rule {RuleName} ({Reason})")]
public readonly partial record struct FirewallBlockedEvent(
   [property: AuditScope("cluster")] string ClusterId,
   [property: AuditActor] string ActorId,
   string RuleName,
   string Reason);
