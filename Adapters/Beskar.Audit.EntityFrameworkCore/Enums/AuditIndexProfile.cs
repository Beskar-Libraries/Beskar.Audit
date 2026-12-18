namespace Beskar.Audit.EntityFrameworkCore.Enums;

/// <summary>
/// Controls which relational secondary indexes are created on the audit entries table.
/// </summary>
public enum AuditIndexProfile : byte
{
   /// <summary>Creates all composite indexes (Scope, ScopeSequence, Actor, Target, Operation, EventCode, Severity, OccurredAt).</summary>
   Full = 0,

   /// <summary>Creates only <c>(ScopeType, ScopeId, OccurredAtUtcTicks)</c> and <c>(ScopeType, ScopeId, ScopeSequence)</c> for high-IOPS workloads.</summary>
   HighThroughput = 1,

   /// <summary>Creates only the primary scope timeline index <c>(ScopeType, ScopeId, OccurredAtUtcTicks)</c>.</summary>
   Minimal = 2
}
