using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Structured completion summary for a grouped audit operation scope.
/// </summary>
public sealed record AuditOperationSummary(
   AuditOperationId OperationId,
   AuditOperationId? ParentOperationId,
   string OperationName,
   AuditScopeKey Scope,
   string? ActorId,
   string? TargetId,
   AuditOperationStatus Status,
   int ChildEventCount,
   TimeSpan Duration,
   string? FailureReason = null);
