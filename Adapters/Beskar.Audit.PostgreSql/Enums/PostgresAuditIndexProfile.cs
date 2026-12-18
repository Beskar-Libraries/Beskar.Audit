namespace Beskar.Audit.PostgreSql.Enums;

/// <summary>
/// Controls how many secondary indexes are created on PostgreSQL audit entry tables.
/// </summary>
public enum PostgresAuditIndexProfile : byte
{
   /// <summary>Creates all query indexes (scope, sequence, actor, target, operation, event code, severity, timestamp).</summary>
   Full = 0,

   /// <summary>Creates only scope-timeline and scope-sequence indexes for sustained high-throughput ingestion.</summary>
   HighThroughput = 1,

   /// <summary>Creates only the primary scope-timeline index for maximum write throughput.</summary>
   Minimal = 2
}
