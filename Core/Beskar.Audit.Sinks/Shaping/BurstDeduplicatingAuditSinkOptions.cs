using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Shaping;

/// <summary>
/// Configuration options for <see cref="BurstDeduplicatingAuditSink"/> burst coalescing.
/// </summary>
public sealed class BurstDeduplicatingAuditSinkOptions
{
   /// <summary>Time window within which identical low-severity repeats are coalesced (default: 5 seconds).</summary>
   public TimeSpan Window { get; set; } = TimeSpan.FromSeconds(5);

   /// <summary>Records with severity greater than or equal to this level bypass coalescing (default: <see cref="AuditSeverity.Warning"/>).</summary>
   public AuditSeverity BypassMinSeverity { get; set; } = AuditSeverity.Warning;

   /// <summary>Maximum number of distinct deduplication keys tracked concurrently to bound memory.</summary>
   public int MaxTrackedKeys { get; set; } = 4_096;

   /// <summary>Optional custom deduplication key selector (defaults to EventCode, Scope, Actor, Target, and payload digest).</summary>
   public Func<AuditRecord, string>? KeySelector { get; set; }

   /// <summary>Time source used to evaluate deduplication window boundaries.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}
