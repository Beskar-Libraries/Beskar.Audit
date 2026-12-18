using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Real-time security or behavioral anomaly alert emitted when a rule triggers on the audit stream.
/// </summary>
public sealed record AuditAlert(
   AuditAlertId Id,
   string RuleId,
   string RuleName,
   AuditSeverity Severity,
   DateTimeOffset TriggeredAtUtc,
   AuditScopeKey Scope,
   string? ActorId,
   string GroupKey,
   int MatchCount,
   TimeSpan Window,
   AuditRecord TriggeringRecord,
   string Summary);
