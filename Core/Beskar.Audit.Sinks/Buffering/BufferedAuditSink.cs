using System.Diagnostics;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Sinks.Internal;

namespace Beskar.Audit.Sinks.Buffering;

/// <summary>
/// Non-blocking <see cref="Channel{T}"/>-backed batching sink decoupling hot request paths from I/O latency
/// with live <see cref="FlushAsync"/> and deterministic <see cref="CompleteAndFlushAsync"/> shutdown draining.
/// </summary>
public sealed class BufferedAuditSink : IAuditFlushableSink, IAsyncDisposable
{
   private static readonly TimeSpan MaxCancelAfterDelay = TimeSpan.FromMilliseconds(int.MaxValue);

   private readonly IAuditSink _inner;
   private readonly BufferedAuditSinkOptions _options;
   private readonly Channel<AuditRecord> _channel;
   private readonly CancellationTokenSource _shutdownCts = new();
   private readonly Lock _flushGate = new();
   private readonly Task _workerTask;

   private CancellationTokenSource _wakeCts = new();
   private bool _wakeCtsDisposed;
   private TaskCompletionSource _progressSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private long _enqueuedCount;
   private long _processedCount;
   private long _flushRequestedTarget;
   private bool _completing;
   private long _droppedCount;
   private int _disposed;

   /// <summary>Approximate number of buffered audit records awaiting flush.</summary>
   public long PendingCount => Math.Max(0, Volatile.Read(ref _enqueuedCount) - Volatile.Read(ref _processedCount));

   /// <summary>Total number of audit records dropped due to bounded buffer overflow.</summary>
   public long DroppedCount => Volatile.Read(ref _droppedCount);

   /// <summary>Creates a buffered batching sink wrapping <paramref name="inner"/>.</summary>
   public BufferedAuditSink(IAuditSink inner, BufferedAuditSinkOptions? options = null)
   {
      _inner = inner ?? throw new ArgumentNullException(nameof(inner));
      _options = options ?? new BufferedAuditSinkOptions();

      var capacity = Math.Max(1, _options.BoundedCapacity);

      _channel = Channel.CreateBounded<AuditRecord>(
         new BoundedChannelOptions(capacity)
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = AuditOverflowPolicyMapper.ToChannelFullMode(_options.OverflowPolicy)
         },
         itemDropped: _ =>
         {
            Interlocked.Increment(ref _droppedCount);
            Interlocked.Increment(ref _processedCount);
            _options.OnDropped?.Invoke(1);
            SignalProgress();
         });

      _workerTask = Task.Run(ProcessLoopAsync);
   }

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      Interlocked.Increment(ref _enqueuedCount);

      if (_channel.Writer.TryWrite(record))
      {
         return ValueTask.CompletedTask;
      }

      return WriteSlowAsync(record, ct);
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

   private async ValueTask WriteSlowAsync(AuditRecord record, CancellationToken ct)
   {
      try
      {
         await _channel.Writer.WriteAsync(record, ct).ConfigureAwait(false);
      }
      catch
      {
         Interlocked.Increment(ref _processedCount);
         SignalProgress();
         throw;
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      var target = Volatile.Read(ref _enqueuedCount);

      while (Volatile.Read(ref _processedCount) < target)
      {
         Task waitTask;

         using (_flushGate.EnterScope())
         {
            if (Volatile.Read(ref _processedCount) >= target || _workerTask.IsCompleted)
            {
               break;
            }

            if (target > _flushRequestedTarget)
            {
               _flushRequestedTarget = target;
            }

            waitTask = _progressSignal.Task;

            if (!_wakeCtsDisposed && !_wakeCts.IsCancellationRequested)
            {
               _wakeCts.Cancel();
            }
         }

         await waitTask.WaitAsync(ct).ConfigureAwait(false);
      }

      if (_inner is IAuditFlushableSink flushable)
      {
         await flushable.FlushAsync(ct).ConfigureAwait(false);
      }
   }

   /// <summary>Completes the channel and awaits draining every buffered record to the inner sink.</summary>
   public async Task CompleteAndFlushAsync(CancellationToken ct = default)
   {
      _channel.Writer.TryComplete();
      MarkCompletingAndCancelWake();
      await _workerTask.WaitAsync(ct).ConfigureAwait(false);

      if (_inner is IAuditFlushableSink flushable)
      {
         await flushable.FlushAsync(ct).ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _channel.Writer.TryComplete();
      MarkCompletingAndCancelWake();

      try
      {
         await _workerTask.ConfigureAwait(false);

         if (_inner is IAuditFlushableSink flushable)
         {
            await flushable.FlushAsync(CancellationToken.None).ConfigureAwait(false);
         }
      }
      finally
      {
         await _shutdownCts.CancelAsync().ConfigureAwait(false);
         _shutdownCts.Dispose();

         using (_flushGate.EnterScope())
         {
            _wakeCtsDisposed = true;
            _wakeCts.Dispose();
         }
      }
   }

   private async Task ProcessLoopAsync()
   {
      var maxBatchSize = Math.Max(1, _options.MaxBatchSize);
      var batch = new List<AuditRecord>(maxBatchSize);
      var reader = _channel.Reader;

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

               if (!TryAcquireWakeToken(out var wakeToken))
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
                  ResetWakeTokenIfIdle();
                  break;
               }
            }

            if (batch.Count > 0)
            {
               await FlushBatchSafeAsync(batch).ConfigureAwait(false);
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
            await FlushBatchSafeAsync(batch).ConfigureAwait(false);
            batch.Clear();
         }
      }

      if (batch.Count > 0)
      {
         await FlushBatchSafeAsync(batch).ConfigureAwait(false);
      }

      SignalProgress();
   }

   private async Task FlushBatchSafeAsync(List<AuditRecord> batch)
   {
      try
      {
         await _inner.WriteBatchAsync(batch, CancellationToken.None).ConfigureAwait(false);
         _options.OnBatchFlushed?.Invoke(batch.Count);
      }
      catch (Exception ex)
      {
         _options.OnFlushError?.Invoke(ex);
      }
      finally
      {
         Interlocked.Add(ref _processedCount, batch.Count);
         SignalProgress();
      }
   }

   private bool TryAcquireWakeToken(out CancellationToken token)
   {
      using (_flushGate.EnterScope())
      {
         if (_completing || Volatile.Read(ref _processedCount) < _flushRequestedTarget)
         {
            token = CancellationToken.None;
            return false;
         }

         if (!_wakeCtsDisposed && _wakeCts.IsCancellationRequested)
         {
            _wakeCts.Dispose();
            _wakeCts = new CancellationTokenSource();
         }

         token = _wakeCtsDisposed ? CancellationToken.None : _wakeCts.Token;
         return true;
      }
   }

   private void MarkCompletingAndCancelWake()
   {
      using (_flushGate.EnterScope())
      {
         _completing = true;

         if (!_wakeCtsDisposed && !_wakeCts.IsCancellationRequested)
         {
            _wakeCts.Cancel();
         }
      }
   }

   private void ResetWakeTokenIfIdle()
   {
      using (_flushGate.EnterScope())
      {
         if (!_completing
            && !_wakeCtsDisposed
            && _wakeCts.IsCancellationRequested
            && Volatile.Read(ref _processedCount) >= _flushRequestedTarget)
         {
            _wakeCts.Dispose();
            _wakeCts = new CancellationTokenSource();
         }
      }
   }

   private void SignalProgress()
   {
      TaskCompletionSource previous;

      using (_flushGate.EnterScope())
      {
         if (!_completing
            && !_wakeCtsDisposed
            && _wakeCts.IsCancellationRequested
            && Volatile.Read(ref _processedCount) >= _flushRequestedTarget)
         {
            _wakeCts.Dispose();
            _wakeCts = new CancellationTokenSource();
         }

         previous = _progressSignal;
         _progressSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      }

      previous.TrySetResult();
   }
}
