using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Real-time security or behavioral anomaly rule evaluated against incoming audit records.
/// </summary>
public interface IAuditAnomalyRule
{
   /// <summary>Stable unique identifier of this detection rule.</summary>
   public string RuleId { get; }

   /// <summary>Human-readable rule name.</summary>
   public string Name { get; }

   /// <summary>Evaluates <paramref name="record"/> at <paramref name="nowUtc"/> and returns an <see cref="AuditAlert"/> if triggered.</summary>
   public AuditAlert? Evaluate(AuditRecord record, DateTimeOffset nowUtc);
}
