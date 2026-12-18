using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Audit store capability supporting policy-driven retention purging while respecting legal holds.
/// </summary>
public interface IAuditPurgeable
{
   /// <summary>Deletes expired audit records according to <paramref name="policy"/> and returns the number of purged rows.</summary>
   public ValueTask<long> PurgeExpiredAsync(
      AuditRetentionPolicy policy,
      DateTimeOffset? nowUtc = null,
      CancellationToken ct = default);
}
