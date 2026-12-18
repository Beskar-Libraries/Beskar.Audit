using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Real-time publish/subscribe stream broadcasting recorded audit entries to live subscribers.
/// </summary>
public interface IAuditLiveStream
{
   /// <summary>Publishes <paramref name="record"/> to all matching active subscribers without blocking writers.</summary>
   public void Publish(AuditRecord record);

   /// <summary>Subscribes to live audit entries optionally filtered by <paramref name="scopeFilter"/> and <paramref name="minSeverity"/>.</summary>
   public IAsyncEnumerable<AuditRecord> SubscribeAsync(
      AuditScopeKey? scopeFilter = null,
      AuditSeverity? minSeverity = null,
      CancellationToken ct = default);
}
