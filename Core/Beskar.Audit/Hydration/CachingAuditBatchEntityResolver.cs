using System.Collections.Concurrent;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Thread-safe, bounded TTL and negative-caching decorator around any <see cref="IAuditBatchEntityResolver"/>.
/// Only cache-miss identifiers are forwarded to the inner resolver.
/// </summary>
public sealed class CachingAuditBatchEntityResolver : IAuditBatchEntityResolver
{
   private static readonly IReadOnlyDictionary<string, AuditResolvedEntity> EmptyDictionary =
      new Dictionary<string, AuditResolvedEntity>(0, StringComparer.Ordinal);

   private readonly IAuditBatchEntityResolver _inner;
   private readonly TimeSpan _ttl;
   private readonly TimeSpan _negativeTtl;
   private readonly int _maxEntries;
   private readonly TimeProvider _timeProvider;
   private readonly ConcurrentDictionary<string, AuditEntityCacheEntry> _cache = new(StringComparer.Ordinal);

   private long _hits;
   private long _misses;

   /// <inheritdoc />
   public string EntityType => _inner.EntityType;

   /// <summary>Total entity lookups satisfied from cache.</summary>
   public long CacheHits => Volatile.Read(ref _hits);

   /// <summary>Total entity lookups missed and forwarded to the inner resolver.</summary>
   public long CacheMisses => Volatile.Read(ref _misses);

   /// <summary>Creates a bounded TTL caching wrapper around <paramref name="inner"/>.</summary>
   public CachingAuditBatchEntityResolver(
      IAuditBatchEntityResolver inner,
      TimeSpan? ttl = null,
      TimeSpan? negativeTtl = null,
      int maxEntries = 10_000,
      TimeProvider? timeProvider = null)
   {
      _inner = inner ?? throw new ArgumentNullException(nameof(inner));
      _ttl = ttl ?? TimeSpan.FromMinutes(2);
      _negativeTtl = negativeTtl ?? TimeSpan.FromSeconds(30);
      _maxEntries = Math.Max(16, maxEntries);
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(ids);

      if (ids.Count == 0)
      {
         return EmptyDictionary;
      }

      var now = _timeProvider.GetUtcNow();
      var result = new Dictionary<string, AuditResolvedEntity>(ids.Count, StringComparer.Ordinal);
      HashSet<string>? missSet = null;
      List<string>? misses = null;

      foreach (var id in ids)
      {
         if (_cache.TryGetValue(id, out var entry) && entry.ExpiresAtUtc > now)
         {
            Interlocked.Increment(ref _hits);

            if (entry.Entity is not null)
            {
               result[id] = entry.Entity;
            }
         }
         else
         {
            missSet ??= new HashSet<string>(StringComparer.Ordinal);

            if (missSet.Add(id))
            {
               Interlocked.Increment(ref _misses);
               misses ??= [];
               misses.Add(id);
            }
         }
      }

      if (misses is null || misses.Count == 0)
      {
         return result;
      }

      var fetched = await _inner.ResolveBatchAsync(misses, ct).ConfigureAwait(false);
      var fetchedAt = _timeProvider.GetUtcNow();

      if (_cache.Count + misses.Count > _maxEntries)
      {
         PruneExpired(fetchedAt);
      }

      var positiveExpiry = fetchedAt + _ttl;
      var negativeExpiry = fetchedAt + _negativeTtl;

      for (var i = 0; i < misses.Count; i++)
      {
         var id = misses[i];

         if (fetched.TryGetValue(id, out var entity))
         {
            result[id] = entity;

            if (_cache.Count < _maxEntries)
            {
               _cache[id] = new AuditEntityCacheEntry(entity, positiveExpiry);
            }
         }
         else if (_negativeTtl > TimeSpan.Zero && _cache.Count < _maxEntries)
         {
            _cache[id] = new AuditEntityCacheEntry(null, negativeExpiry);
         }
      }

      return result;
   }

   /// <summary>Evicts a single cached entity identifier.</summary>
   public bool Invalidate(string id)
      => _cache.TryRemove(id, out _);

   /// <summary>Clears all entries from the cache.</summary>
   public void Clear()
      => _cache.Clear();

   private void PruneExpired(DateTimeOffset now)
   {
      foreach (var entry in _cache)
      {
         if (entry.Value.ExpiresAtUtc <= now)
         {
            _cache.TryRemove(entry.Key, out _);
         }
      }

      if (_cache.Count >= _maxEntries)
      {
         _cache.Clear();
      }
   }
}
