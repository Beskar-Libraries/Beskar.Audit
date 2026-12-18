using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Orchestrates zero-N+1, concurrent batch hydration across an <see cref="AuditPage"/>,
/// invoking each registered <see cref="IAuditBatchEntityResolver"/> at most once per page.
/// </summary>
public sealed class AuditBatchHydrator
{
   private static readonly IReadOnlyDictionary<string, AuditResolvedEntity> EmptyBucket =
      new Dictionary<string, AuditResolvedEntity>(0, StringComparer.Ordinal);

   private readonly Dictionary<string, IAuditBatchEntityResolver> _resolvers = new(StringComparer.OrdinalIgnoreCase);
   private readonly Dictionary<string, List<IAuditEntityIdExtractor>> _extractors = new(StringComparer.OrdinalIgnoreCase);
   private readonly Func<string, string, AuditResolvedEntity>? _deletedFallbackFactory;
   private readonly Action<Exception, string>? _onResolverError;

   /// <summary>Gets all logical entity types configured with a batch resolver.</summary>
   public IReadOnlyCollection<string> RegisteredEntityTypes => _resolvers.Keys;

   /// <summary>Creates a batch hydrator combining entity resolvers, extractors, and optional error or deleted-entity hooks.</summary>
   public AuditBatchHydrator(
      IEnumerable<IAuditBatchEntityResolver> resolvers,
      IEnumerable<IAuditEntityIdExtractor>? extractors = null,
      Func<string, string, AuditResolvedEntity>? deletedFallbackFactory = null,
      Action<Exception, string>? onResolverError = null)
   {
      ArgumentNullException.ThrowIfNull(resolvers);

      foreach (var resolver in resolvers)
      {
         _resolvers[resolver.EntityType] = resolver;
      }

      if (extractors is not null)
      {
         foreach (var extractor in extractors)
         {
            if (!_extractors.TryGetValue(extractor.EntityType, out var list))
            {
               list = [];
               _extractors[extractor.EntityType] = list;
            }

            list.Add(extractor);
         }
      }

      if (_resolvers.ContainsKey("user") && !_extractors.ContainsKey("user"))
      {
         _extractors["user"] = [AuditEntityIdExtractors.ActorAndTarget("user")];
      }

      _deletedFallbackFactory = deletedFallbackFactory;
      _onResolverError = onResolverError;
   }

   /// <summary>Hydrates all matching entity references across <paramref name="page"/>.</summary>
   public ValueTask<AuditHydratedPage> HydrateAsync(
      AuditPage page,
      IReadOnlyCollection<string>? includeEntityTypes = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(page);

      return HydrateAsync(page.Items, page.NextCursor, page.HasMore, includeEntityTypes, ct);
   }

   /// <summary>Hydrates all matching entity references across <paramref name="items"/>.</summary>
   public async ValueTask<AuditHydratedPage> HydrateAsync(
      IReadOnlyList<AuditRecord> items,
      AuditCursor? nextCursor = null,
      bool hasMore = false,
      IReadOnlyCollection<string>? includeEntityTypes = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(items);

      var resolvedMap = new Dictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>>(StringComparer.OrdinalIgnoreCase);

      if (items.Count == 0 || _resolvers.Count == 0)
      {
         return new AuditHydratedPage(items, nextCursor, hasMore, resolvedMap);
      }

      var includeSet = BuildIncludeSet(includeEntityTypes);
      var workItems = CollectWorkItems(items, includeSet);

      if (workItems.Count == 0)
      {
         return new AuditHydratedPage(items, nextCursor, hasMore, resolvedMap);
      }

      if (workItems.Count == 1)
      {
         var single = workItems[0];
         var resolved = await ResolveOneTypeAsync(single.EntityType, single.Resolver, single.Ids, ct).ConfigureAwait(false);
         resolvedMap[resolved.EntityType] = resolved.Map;

         return new AuditHydratedPage(items, nextCursor, hasMore, resolvedMap);
      }

      var tasks = new Task<(string EntityType, IReadOnlyDictionary<string, AuditResolvedEntity> Map)>[workItems.Count];

      for (var i = 0; i < workItems.Count; i++)
      {
         var item = workItems[i];
         tasks[i] = ResolveOneTypeAsync(item.EntityType, item.Resolver, item.Ids, ct);
      }

      var completed = await Task.WhenAll(tasks).ConfigureAwait(false);

      for (var i = 0; i < completed.Length; i++)
      {
         resolvedMap[completed[i].EntityType] = completed[i].Map;
      }

      return new AuditHydratedPage(items, nextCursor, hasMore, resolvedMap);
   }

   private static HashSet<string>? BuildIncludeSet(IReadOnlyCollection<string>? includeEntityTypes)
   {
      if (includeEntityTypes is not { Count: > 0 })
      {
         return null;
      }

      foreach (var entityType in includeEntityTypes)
      {
         if (string.Equals(entityType, "*", StringComparison.Ordinal)
            || string.Equals(entityType, "all", StringComparison.OrdinalIgnoreCase))
         {
            return null;
         }
      }

      return new HashSet<string>(includeEntityTypes, StringComparer.OrdinalIgnoreCase);
   }

   private List<(string EntityType, IAuditBatchEntityResolver Resolver, HashSet<string> Ids)> CollectWorkItems(
      IReadOnlyList<AuditRecord> items,
      HashSet<string>? includeSet)
   {
      var workItems = new List<(string EntityType, IAuditBatchEntityResolver Resolver, HashSet<string> Ids)>();

      foreach (var entry in _resolvers)
      {
         var entityType = entry.Key;

         if (includeSet is not null && !includeSet.Contains(entityType))
         {
            continue;
         }

         if (!_extractors.TryGetValue(entityType, out var typeExtractors) || typeExtractors.Count == 0)
         {
            continue;
         }

         var distinctIds = new HashSet<string>(StringComparer.Ordinal);

         for (var i = 0; i < items.Count; i++)
         {
            var record = items[i];

            for (var e = 0; e < typeExtractors.Count; e++)
            {
               typeExtractors[e].CollectIds(record, distinctIds);
            }
         }

         if (distinctIds.Count > 0)
         {
            workItems.Add((entityType, entry.Value, distinctIds));
         }
      }

      return workItems;
   }

   private async Task<(string EntityType, IReadOnlyDictionary<string, AuditResolvedEntity> Map)> ResolveOneTypeAsync(
      string entityType,
      IAuditBatchEntityResolver resolver,
      HashSet<string> ids,
      CancellationToken ct)
   {
      try
      {
         var fetched = await resolver.ResolveBatchAsync(ids, ct).ConfigureAwait(false);

         if (_deletedFallbackFactory is null)
         {
            return (entityType, fetched);
         }

         var anyMissing = false;

         foreach (var id in ids)
         {
            if (!fetched.ContainsKey(id))
            {
               anyMissing = true;
               break;
            }
         }

         if (!anyMissing)
         {
            return (entityType, fetched);
         }

         var enriched = new Dictionary<string, AuditResolvedEntity>(ids.Count, StringComparer.Ordinal);

         foreach (var id in ids)
         {
            enriched[id] = fetched.TryGetValue(id, out var found)
               ? found
               : _deletedFallbackFactory(entityType, id);
         }

         return (entityType, enriched);
      }
      catch (Exception ex) when (ex is not OperationCanceledException && _onResolverError is not null)
      {
         _onResolverError(ex, entityType);
         return (entityType, EmptyBucket);
      }
   }
}
