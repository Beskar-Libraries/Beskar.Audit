using System.Diagnostics;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Internal;

namespace Beskar.Audit.Sinks.Buffering;

/// <summary>
/// High-throughput multi-core buffered sink partitioning records deterministically by <see cref="AuditScopeKey"/>
/// across <c>N</c> independent channels, strictly preserving per-scope ordering while scaling flushing
/// and optional lock-free per-scope hash chaining across CPU cores.
/// </summary>
public sealed class ShardedBufferedAuditSink : IAuditFlushableSink, IAsyncDisposable
{
   private static readonly TimeSpan MaxCancelAfterDelay = TimeSpan.FromMilliseconds(int.MaxValue);

   private readonly AuditShardState[] _shards;
   private readonly IAuditFlushableSink[] _uniqueFlushableSinks;
   private readonly ShardedBufferedAuditSinkOptions _options;
   private readonly IAuditHasher? _hasher;
   private readonly CancellationTokenSource _shutdownCts = new();

   private long _droppedCount;
   private int _disposed;

   /// <summary>Gets the number of active independent shard workers.</summary>
   public int ShardCount => _shards.Length;

   /// <summary>Total number of audit records dropped due to shard buffer overflow.</summary>
   public long DroppedCount => Volatile.Read(ref _droppedCount);

   /// <summary>Creates a sharded buffered sink forwarding all shards to <paramref name="sharedInnerSink"/>.</summary>
   public ShardedBufferedAuditSink(
      IAuditSink sharedInnerSink,
      ShardedBufferedAuditSinkOptions? options = null,
      IAuditHasher? hasher = null)
      : this(_ => sharedInnerSink ?? throw new ArgumentNullException(nameof(sharedInnerSink)), options, hasher)
   {
   }

   /// <summary>Creates a sharded buffered sink invoking <paramref name="shardSinkFactory"/> per shard index.</summary>
   public ShardedBufferedAuditSink(
      Func<int, IAuditSink> shardSinkFactory,
      ShardedBufferedAuditSinkOptions? options = null,
      IAuditHasher? hasher = null)
   {
      ArgumentNullException.ThrowIfNull(shardSinkFactory);

      _options = options ?? new ShardedBufferedAuditSinkOptions();
      _hasher = hasher;

      if (_options.AssignHashChainPerShard && _hasher is null)
      {
         throw new ArgumentNullException(
            nameof(hasher),
            "An IAuditHasher is required when AssignHashChainPerShard is enabled.");
      }

      var count = Math.Max(1, _options.ShardCount);
      var capacity = Math.Max(1, _options.BoundedCapacityPerShard);
      var fullMode = AuditOverflowPolicyMapper.ToChannelFullMode(_options.OverflowPolicy);

      _shards = new AuditShardState[count];
      var uniqueFlushables = new List<IAuditFlushableSink>();

      var createdShards = 0;

      try
      {
         for (var i = 0; i < count; i++)
         {
            var sink = shardSinkFactory(i)
               ?? throw new InvalidOperationException($"Shard sink factory returned null for shard {i}.");

            if (sink is IAuditFlushableSink flushable && !ContainsReference(uniqueFlushables, flushable))
            {
               uniqueFlushables.Add(flushable);
            }

            AuditShardState? shardRef = null;

            var channel = Channel.CreateBounded<AuditRecord>(
               new BoundedChannelOptions(capacity)
               {
                  SingleReader = true,
                  SingleWriter = false,
                  FullMode = fullMode
               },
               itemDropped: _ =>
               {
                  Interlocked.Increment(ref _droppedCount);

                  if (shardRef is not null)
                  {
                     Interlocked.Increment(ref shardRef.ProcessedCount);
                     SignalProgress(shardRef);
                  }

                  _options.OnDropped?.Invoke(1);
               });

            var shard = new AuditShardState(i, sink, channel, _options.AssignHashChainPerShard);
            shardRef = shard;
            _shards[i] = shard;
            createdShards++;
         }
      }
      catch
      {
         _shutdownCts.Cancel();
         _shutdownCts.Dispose();

         for (var i = 0; i < createdShards; i++)
         {
            _shards[i].Channel.Writer.TryComplete();
            _shards[i].WakeCtsDisposed = true;
            _shards[i].WakeCts.Dispose();
         }

         throw;
      }

      for (var i = 0; i < count; i++)
      {
         var shard = _shards[i];
         shard.WorkerTask = Task.Run(() => ProcessShardLoopAsync(shard));
      }

      _uniqueFlushableSinks = uniqueFlushables.Count == 0 ? [] : [.. uniqueFlushables];
   }

   /// <summary>Returns the deterministic shard index assigned to <paramref name="scope"/>.</summary>
   public int GetShardIndex(AuditScopeKey scope)
      => (int)(scope.ComputeShardHash() % (uint)_shards.Length);

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var shard = _shards[GetShardIndex(record.ScopeKey)];
      Interlocked.Increment(ref shard.EnqueuedCount);

      if (shard.Channel.Writer.TryWrite(record))
      {
         return ValueTask.CompletedTask;
      }

      return WriteShardSlowAsync(shard, record, ct);
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      for (var i = 0; i < records.Count; i++)
      {
         await WriteAsync(records[i], ct).ConfigureAwait(false);
      }
   }

   private static async ValueTask WriteShardSlowAsync(AuditShardState shard, AuditRecord record, CancellationToken ct)
   {
      try
      {
         await shard.Channel.Writer.WriteAsync(record, ct).ConfigureAwait(false);
      }
      catch
      {
         Interlocked.Increment(ref shard.ProcessedCount);
         SignalProgress(shard);
         throw;
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      var targets = new long[_shards.Length];

      for (var i = 0; i < _shards.Length; i++)
      {
         targets[i] = Volatile.Read(ref _shards[i].EnqueuedCount);
      }

      for (var i = 0; i < _shards.Length; i++)
      {
         var shard = _shards[i];
         var target = targets[i];

         while (Volatile.Read(ref shard.ProcessedCount) < target)
         {
            Task waitTask;

            using (shard.FlushGate.EnterScope())
            {
               if (Volatile.Read(ref shard.ProcessedCount) >= target || shard.WorkerTask.IsCompleted)
               {
                  break;
               }

               if (target > shard.FlushRequestedTarget)
               {
                  shard.FlushRequestedTarget = target;
               }

               waitTask = shard.ProgressSignal.Task;

               if (!shard.WakeCtsDisposed && !shard.WakeCts.IsCancellationRequested)
               {
                  shard.WakeCts.Cancel();
               }
            }

            await waitTask.WaitAsync(ct).ConfigureAwait(false);
         }
      }

      await FlushUniqueInnerSinksAsync(ct).ConfigureAwait(false);
   }

   /// <summary>Completes all shard channels and awaits draining every buffered batch across all workers.</summary>
   public async Task CompleteAndFlushAsync(CancellationToken ct = default)
   {
      var tasks = new Task[_shards.Length];

      for (var i = 0; i < _shards.Length; i++)
      {
         var shard = _shards[i];
         shard.Channel.Writer.TryComplete();
         MarkCompletingAndCancelWake(shard);
         tasks[i] = shard.WorkerTask;
      }

      await Task.WhenAll(tasks).WaitAsync(ct).ConfigureAwait(false);
      await FlushUniqueInnerSinksAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      try
      {
         await CompleteAndFlushAsync().ConfigureAwait(false);
      }
      finally
      {
         _shutdownCts.Cancel();
         _shutdownCts.Dispose();

         for (var i = 0; i < _shards.Length; i++)
         {
            using (_shards[i].FlushGate.EnterScope())
            {
               _shards[i].WakeCtsDisposed = true;
               _shards[i].WakeCts.Dispose();
            }
         }
      }
   }

   private async Task ProcessShardLoopAsync(AuditShardState shard)
   {
      var maxBatchSize = Math.Max(1, _options.MaxBatchSize);
      var batch = new List<AuditRecord>(maxBatchSize);
      var reader = shard.Channel.Reader;

      try
      {
         while (await reader.WaitToReadAsync(_shutdownCts.Token).ConfigureAwait(false))
         {
            batch.Clear();
            var batchStartTimestamp = Stopwatch.GetTimestamp();

            while (batch.Count < maxBatchSize)
            {
               if (reader.TryRead(out var item))
               {
                  batch.Add(item);
                  continue;
               }

               var remaining = _options.FlushInterval - Stopwatch.GetElapsedTime(batchStartTimestamp);

               if (remaining <= TimeSpan.Zero || batch.Count == 0)
               {
                  break;
               }

               if (!TryAcquireWakeToken(shard, out var wakeToken))
               {
                  break;
               }

               using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token, wakeToken);
               var waitDuration = remaining > MaxCancelAfterDelay ? MaxCancelAfterDelay : remaining;
               linkedCts.CancelAfter(waitDuration);

               try
               {
                  if (!await reader.WaitToReadAsync(linkedCts.Token).ConfigureAwait(false))
                  {
                     break;
                  }
               }
               catch (OperationCanceledException) when (!_shutdownCts.IsCancellationRequested)
               {
                  ResetWakeTokenIfIdle(shard);
                  break;
               }
            }

            if (batch.Count > 0)
            {
               await FlushShardBatchAsync(shard, batch).ConfigureAwait(false);
            }
         }
      }
      catch (OperationCanceledException)
      {
         // ignored
      }

      batch.Clear();

      while (reader.TryRead(out var remainingItem))
      {
         batch.Add(remainingItem);

         if (batch.Count >= maxBatchSize)
         {
            await FlushShardBatchAsync(shard, batch).ConfigureAwait(false);
            batch.Clear();
         }
      }

      if (batch.Count > 0)
      {
         await FlushShardBatchAsync(shard, batch).ConfigureAwait(false);
      }

      SignalProgress(shard);
   }

   private Dictionary<AuditScopeKey, AuditChainHead>? StampBatchStaged(
      AuditShardState shard,
      List<AuditRecord> batch)
   {
      if (shard.ChainHeads is null || _hasher is null)
      {
         return null;
      }

      Dictionary<AuditScopeKey, AuditChainHead>? stagedHeads = null;

      for (var i = 0; i < batch.Count; i++)
      {
         var record = batch[i];
         var scopeKey = record.ScopeKey;

         if (!record.Hash.IsEmpty)
         {
            if (record.ScopeSequence.Value > 0)
            {
               stagedHeads ??= [];
               var hasHead = stagedHeads.TryGetValue(scopeKey, out var existingHead)
                  || shard.ChainHeads.TryGetValue(scopeKey, out existingHead);

               if (!hasHead || record.ScopeSequence > existingHead.LastSequence)
               {
                  stagedHeads[scopeKey] = new AuditChainHead(record.ScopeSequence, record.Hash);
               }
            }

            continue;
         }

         stagedHeads ??= [];

         AuditSequenceNumber nextSequence;
         AuditHash previousHash;

         if (stagedHeads.TryGetValue(scopeKey, out var head)
            || shard.ChainHeads.TryGetValue(scopeKey, out head))
         {
            nextSequence = head.LastSequence.Next();
            previousHash = head.LastHash;
         }
         else
         {
            nextSequence = AuditSequenceNumber.First;
            previousHash = AuditHash.Genesis;
         }

         var hash = _hasher.ComputeRecordHash(record, nextSequence, previousHash);
         stagedHeads[scopeKey] = new AuditChainHead(nextSequence, hash);
         batch[i] = record.WithChainStamp(nextSequence, previousHash, hash);
      }

      return stagedHeads;
   }

   private async Task FlushShardBatchAsync(AuditShardState shard, List<AuditRecord> batch)
   {
      try
      {
         var stagedHeads = StampBatchStaged(shard, batch);
         await shard.Sink.WriteBatchAsync(batch, CancellationToken.None).ConfigureAwait(false);

         if (stagedHeads is not null && shard.ChainHeads is not null)
         {
            foreach (var entry in stagedHeads)
            {
               shard.ChainHeads[entry.Key] = entry.Value;
            }
         }

         _options.OnBatchFlushed?.Invoke(batch.Count);
      }
      catch (Exception ex)
      {
         _options.OnFlushError?.Invoke(ex, shard.Index);
      }
      finally
      {
         Interlocked.Add(ref shard.ProcessedCount, batch.Count);
         SignalProgress(shard);
      }
   }

   private async ValueTask FlushUniqueInnerSinksAsync(CancellationToken ct)
   {
      for (var i = 0; i < _uniqueFlushableSinks.Length; i++)
      {
         await _uniqueFlushableSinks[i].FlushAsync(ct).ConfigureAwait(false);
      }
   }

   private static bool ContainsReference(List<IAuditFlushableSink> list, IAuditFlushableSink candidate)
   {
      for (var i = 0; i < list.Count; i++)
      {
         if (ReferenceEquals(list[i], candidate))
         {
            return true;
         }
      }

      return false;
   }

   private static bool TryAcquireWakeToken(AuditShardState shard, out CancellationToken token)
   {
      using (shard.FlushGate.EnterScope())
      {
         if (shard.Completing || Volatile.Read(ref shard.ProcessedCount) < shard.FlushRequestedTarget)
         {
            token = CancellationToken.None;
            return false;
         }

         if (!shard.WakeCtsDisposed && shard.WakeCts.IsCancellationRequested)
         {
            shard.WakeCts.Dispose();
            shard.WakeCts = new CancellationTokenSource();
         }

         token = shard.WakeCtsDisposed ? CancellationToken.None : shard.WakeCts.Token;
         return true;
      }
   }

   private static void MarkCompletingAndCancelWake(AuditShardState shard)
   {
      using (shard.FlushGate.EnterScope())
      {
         shard.Completing = true;

         if (!shard.WakeCtsDisposed && !shard.WakeCts.IsCancellationRequested)
         {
            shard.WakeCts.Cancel();
         }
      }
   }

   private static void ResetWakeTokenIfIdle(AuditShardState shard)
   {
      using (shard.FlushGate.EnterScope())
      {
         if (!shard.Completing
            && !shard.WakeCtsDisposed
            && shard.WakeCts.IsCancellationRequested
            && Volatile.Read(ref shard.ProcessedCount) >= shard.FlushRequestedTarget)
         {
            shard.WakeCts.Dispose();
            shard.WakeCts = new CancellationTokenSource();
         }
      }
   }

   private static void SignalProgress(AuditShardState shard)
   {
      TaskCompletionSource previous;

      using (shard.FlushGate.EnterScope())
      {
         if (!shard.Completing
            && !shard.WakeCtsDisposed
            && shard.WakeCts.IsCancellationRequested
            && Volatile.Read(ref shard.ProcessedCount) >= shard.FlushRequestedTarget)
         {
            shard.WakeCts.Dispose();
            shard.WakeCts = new CancellationTokenSource();
         }

         previous = shard.ProgressSignal;
         shard.ProgressSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      }

      previous.TrySetResult();
   }
}
