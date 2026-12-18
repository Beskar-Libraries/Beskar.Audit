using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Internal;

namespace Beskar.Audit.Sinks.Memory;

/// <summary>
/// Thread-safe, optionally bounded in-memory audit store implementing
/// <see cref="IAuditSink"/>, <see cref="IAuditReader"/>, <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>.
/// </summary>
public sealed class InMemoryAuditSink(
   int maxRecords = 0,
   IAuditHasher? hasher = null)
   : IAuditSink, IAuditReader, IAuditPurgeable, IAuditCheckpointStore
{
   private readonly Lock _lock = new();
   private readonly List<AuditRecord> _records = [];
   private readonly Dictionary<AuditScopeKey, List<AuditCheckpoint>> _checkpoints = [];
   private readonly int _maxRecords = Math.Max(0, maxRecords);

   private readonly IAuditHasher _hasher = hasher ?? DefaultAuditHasher.Instance;

   /// <summary>Gets the current number of stored audit records.</summary>
   public int Count
   {
      get
      {
         using (_lock.EnterScope())
         {
            return _records.Count;
         }
      }
   }

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      using (_lock.EnterScope())
      {
         _records.Add(record);
         TrimIfNeeded();
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return ValueTask.CompletedTask;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      using (_lock.EnterScope())
      {
         for (var i = 0; i < records.Count; i++)
         {
            _records.Add(records[i]);
         }

         TrimIfNeeded();
      }

      return ValueTask.CompletedTask;
   }

   /// <summary>Returns a point-in-time array snapshot of all stored audit records.</summary>
   public IReadOnlyList<AuditRecord> Snapshot()
   {
      using (_lock.EnterScope())
      {
         return _records.Count == 0 ? [] : [.. _records];
      }
   }

   /// <summary>Removes all stored audit records and checkpoints.</summary>
   public void Clear()
   {
      using (_lock.EnterScope())
      {
         _records.Clear();
         _checkpoints.Clear();
      }
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      var snapshot = Snapshot();
      var matched = new List<AuditRecord>();

      for (var i = 0; i < snapshot.Count; i++)
      {
         ct.ThrowIfCancellationRequested();

         if (AuditQueryMatcher.Matches(snapshot[i], query))
         {
            matched.Add(snapshot[i]);
         }
      }

      matched.Sort(query.SortDirection == AuditSortDirection.Ascending
         ? AuditQueryMatcher.CompareAscending
         : AuditQueryMatcher.CompareDescending);

      var limit = query.Limit <= 0 ? int.MaxValue : query.Limit;
      var start = query.Cursor.HasValue ? 0 : Math.Max(0, query.Offset);
      var end = start >= matched.Count ? start : start + Math.Min(matched.Count - start, limit);

      for (var i = start; i < end; i++)
      {
         ct.ThrowIfCancellationRequested();
         yield return matched[i];
      }

      await Task.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
      => AuditSinkPaging.QueryPageAsync(this, query, ct);

   /// <inheritdoc />
   public ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      var snapshot = Snapshot();
      long total = 0;

      for (var i = 0; i < snapshot.Count; i++)
      {
         if (AuditQueryMatcher.Matches(snapshot[i], query))
         {
            total++;
         }
      }

      return ValueTask.FromResult(total);
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
      => AuditSinkChainVerifier.VerifyScopeAsync(this, scope, _hasher, ct);

   /// <inheritdoc />
   public ValueTask<long> PurgeExpiredAsync(
      AuditRetentionPolicy policy,
      DateTimeOffset? nowUtc = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(policy);

      var now = nowUtc ?? DateTimeOffset.UtcNow;
      long removed = 0;

      using (_lock.EnterScope())
      {
         for (var i = _records.Count - 1; i >= 0; i--)
         {
            if (policy.IsExpired(_records[i], now))
            {
               _records.RemoveAt(i);
               removed++;
            }
         }
      }

      return ValueTask.FromResult(removed);
   }

   /// <inheritdoc />
   public ValueTask SaveCheckpointAsync(AuditCheckpoint checkpoint, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);

      using (_lock.EnterScope())
      {
         if (!_checkpoints.TryGetValue(checkpoint.Scope, out var list))
         {
            list = [];
            _checkpoints[checkpoint.Scope] = list;
         }

         list.Add(checkpoint);
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask<AuditCheckpoint?> GetLatestCheckpointAsync(AuditScopeKey scope, CancellationToken ct = default)
   {
      using (_lock.EnterScope())
      {
         if (!_checkpoints.TryGetValue(scope, out var list) || list.Count == 0)
         {
            return ValueTask.FromResult<AuditCheckpoint?>(null);
         }

         var latest = list[0];

         for (var i = 1; i < list.Count; i++)
         {
            if (list[i].UpToSequence > latest.UpToSequence)
            {
               latest = list[i];
            }
         }

         return ValueTask.FromResult<AuditCheckpoint?>(latest);
      }
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditCheckpoint> GetCheckpointsAsync(
      AuditScopeKey scope,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      AuditCheckpoint[] snapshot;

      using (_lock.EnterScope())
      {
         if (!_checkpoints.TryGetValue(scope, out var list) || list.Count == 0)
         {
            snapshot = [];
         }
         else
         {
            snapshot = [.. list];
            Array.Sort(snapshot, static (left, right) => left.UpToSequence.CompareTo(right.UpToSequence));
         }
      }

      for (var i = 0; i < snapshot.Length; i++)
      {
         ct.ThrowIfCancellationRequested();
         yield return snapshot[i];
      }

      await Task.CompletedTask;
   }

   private void TrimIfNeeded()
   {
      if (_maxRecords > 0 && _records.Count > _maxRecords)
      {
         _records.RemoveRange(0, _records.Count - _maxRecords);
      }
   }
}
