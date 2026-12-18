using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class DelegateEntityResolver(
   string entityType,
   Func<IReadOnlyCollection<string>, IReadOnlyDictionary<string, AuditResolvedEntity>> resolverFunc)
   : IAuditBatchEntityResolver
{
   private int _callCount;
   private readonly List<string[]> _requestedBatches = [];

   public string EntityType { get; } = entityType;

   public int CallCount => Volatile.Read(ref _callCount);

   public IReadOnlyList<string[]> RequestedBatches => _requestedBatches;

   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      Interlocked.Increment(ref _callCount);
      _requestedBatches.Add([.. ids]);

      var result = resolverFunc(ids);
      return ValueTask.FromResult(result);
   }
}
