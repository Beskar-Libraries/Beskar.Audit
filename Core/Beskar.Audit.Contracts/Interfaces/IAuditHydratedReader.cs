using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Queries audit pages and batch-hydrates referenced entity metadata without N+1 lookups.
/// </summary>
public interface IAuditHydratedReader
{
   /// <summary>Executes <paramref name="query"/> and hydrates all referenced entities in batched lookups per entity type.</summary>
   public ValueTask<AuditHydratedPage> QueryHydratedPageAsync(AuditQuery query, CancellationToken ct = default);

   /// <summary>Batch-hydrates all referenced entities across an already-fetched <paramref name="page"/>.</summary>
   public ValueTask<AuditHydratedPage> HydratePageAsync(AuditPage page, CancellationToken ct = default);
}
