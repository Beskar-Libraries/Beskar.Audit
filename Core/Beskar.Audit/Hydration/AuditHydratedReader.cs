using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Default <see cref="IAuditHydratedReader"/> combining an <see cref="IAuditReader"/> with an <see cref="AuditBatchHydrator"/>.
/// </summary>
public sealed class AuditHydratedReader(
   IAuditReader reader,
   AuditBatchHydrator hydrator) : IAuditHydratedReader
{
   private readonly IAuditReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));
   private readonly AuditBatchHydrator _hydrator = hydrator ?? throw new ArgumentNullException(nameof(hydrator));

   /// <inheritdoc />
   public async ValueTask<AuditHydratedPage> QueryHydratedPageAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      var page = await _reader.QueryPageAsync(query, ct).ConfigureAwait(false);
      return await _hydrator.HydrateAsync(page, ct: ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public ValueTask<AuditHydratedPage> HydratePageAsync(AuditPage page, CancellationToken ct = default)
      => _hydrator.HydrateAsync(page, ct: ct);
}
