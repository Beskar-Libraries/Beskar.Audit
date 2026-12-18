using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Resolves entity metadata cards in a single batched lookup per page to eliminate N+1 audit read queries.
/// </summary>
public interface IAuditBatchEntityResolver
{
   /// <summary>Logical entity type resolved by this component (for example, <c>user</c> or <c>guild</c>).</summary>
   public string EntityType { get; }

   /// <summary>Resolves metadata cards for all distinct <paramref name="ids"/> in a single batch.</summary>
   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default);
}
