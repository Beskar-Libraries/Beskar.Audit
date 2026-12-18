using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Delegate-backed <see cref="IAuditBatchEntityResolver"/> executing a single batched lookup per page.
/// </summary>
public sealed class DelegateAuditBatchEntityResolver : IAuditBatchEntityResolver
{
   private readonly Func<IReadOnlyCollection<string>, CancellationToken, ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>>> _resolveAsync;

   /// <inheritdoc />
   public string EntityType { get; }

   /// <summary>Creates a delegate-backed batch resolver for <paramref name="entityType"/>.</summary>
   public DelegateAuditBatchEntityResolver(
      string entityType,
      Func<IReadOnlyCollection<string>, CancellationToken, ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>>> resolveAsync)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(entityType);
      ArgumentNullException.ThrowIfNull(resolveAsync);

      EntityType = entityType;
      _resolveAsync = resolveAsync;
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
      => _resolveAsync(ids, ct);
}
