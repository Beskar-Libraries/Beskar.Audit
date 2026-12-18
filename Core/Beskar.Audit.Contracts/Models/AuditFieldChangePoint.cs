using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Single chronological mutation of a specific field on an audited entity.
/// </summary>
public sealed record AuditFieldChangePoint(
   AuditRecordId RecordId,
   DateTimeOffset OccurredAtUtc,
   AuditSequenceNumber ScopeSequence,
   string EventCode,
   string? ActorId,
   AuditFieldValue? Before,
   AuditFieldValue? After);
