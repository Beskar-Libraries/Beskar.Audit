using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Benchmarks.Models;

internal sealed class BenchmarkEntityResolver(
   string entityType,
   IReadOnlyDictionary<string, AuditResolvedEntity> directory) : IAuditBatchEntityResolver
{
   public string EntityType { get; } = entityType;

   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      var resolved = new Dictionary<string, AuditResolvedEntity>(ids.Count, StringComparer.Ordinal);

      foreach (var id in ids)
      {
         if (directory.TryGetValue(id, out var card))
         {
            resolved[id] = card;
         }
      }

      return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(resolved);
   }
}
