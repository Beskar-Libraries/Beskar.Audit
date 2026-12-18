namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Difference between two reconstructed point-in-time entity snapshots.
/// </summary>
public sealed record AuditStateDelta(
   AuditStateSnapshot From,
   AuditStateSnapshot To,
   IReadOnlyDictionary<string, AuditFieldDiff> ChangedFields)
{
   /// <summary>Gets whether any field value or deletion state changed between <see cref="From"/> and <see cref="To"/>.</summary>
   public bool HasChanges => ChangedFields.Count > 0 || From.IsDeleted != To.IsDeleted;
}
