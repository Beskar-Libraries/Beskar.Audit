using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Sinks.Files;

namespace Beskar.Audit.Sinks.Resilience;

/// <summary>
/// Resilience decorator wrapping any <see cref="IAuditSink"/> with exponential backoff retries,
/// a circuit breaker, and an optional local disk NDJSON WAL fallback with replay.
/// </summary>
public sealed class ResilientAuditSink : IAuditFlushableSink, IAsyncDisposable, IDisposable
{
   private const int ReplayChunkSize = 256;

   private readonly IAuditSink _primary;
   private readonly ResilientAuditSinkOptions _options;
   private readonly FileAuditSink? _fallbackWal;
   private readonly Lock _circuitGate = new();
   private readonly SemaphoreSlim _replayGate = new(1, 1);

   private int _consecutiveFailures;
   private DateTimeOffset _circuitOpenUntilUtc = DateTimeOffset.MinValue;
   private bool _halfOpenProbeInFlight;
   private int _activeSpills;
   private TaskCompletionSource? _spillsDrained;
   private long _walSpillGeneration;
   private int _disposed;

   /// <summary>Gets whether the circuit breaker is currently open and bypassing the primary sink.</summary>
   public bool IsCircuitOpen
   {
      get
      {
         using (_circuitGate.EnterScope())
         {
            return _options.TimeProvider.GetUtcNow() < _circuitOpenUntilUtc;
         }
      }
   }

   /// <summary>Creates a resilient sink wrapping <paramref name="primary"/>.</summary>
   public ResilientAuditSink(IAuditSink primary, ResilientAuditSinkOptions? options = null)
   {
      _primary = primary ?? throw new ArgumentNullException(nameof(primary));
      _options = options ?? new ResilientAuditSinkOptions();

      if (!string.IsNullOrWhiteSpace(_options.FallbackWalDirectory))
      {
         _fallbackWal = new FileAuditSink(_options.FallbackWalDirectory, filePrefix: "wal-fallback");
      }
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (!TryAcquirePrimaryExecution(out var isHalfOpenProbe))
      {
         await SpillOrThrowAsync([record], new InvalidOperationException("Audit sink circuit breaker is open."), ct).ConfigureAwait(false);
         return;
      }

      Exception? lastException = null;
      var attempts = Math.Max(1, _options.MaxRetries + 1);
      var completedOutcome = false;

      try
      {
         for (var attempt = 0; attempt < attempts; attempt++)
         {
            try
            {
               await _primary.WriteAsync(record, ct).ConfigureAwait(false);
               RecordSuccess();
               completedOutcome = true;
               return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
               lastException = ex;
               _options.OnError?.Invoke(_options.SinkName, ex);

               if (attempt < attempts - 1)
               {
                  _options.OnRetry?.Invoke(_options.SinkName, attempt + 1);
                  await DelayRetryAsync(attempt, ct).ConfigureAwait(false);
               }
            }
         }

         RecordFailure();
         completedOutcome = true;
         await SpillOrThrowAsync([record], lastException!, ct).ConfigureAwait(false);
      }
      finally
      {
         if (isHalfOpenProbe && !completedOutcome)
         {
            ReleaseHalfOpenProbe();
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      if (!TryAcquirePrimaryExecution(out var isHalfOpenProbe))
      {
         await SpillOrThrowAsync(records, new InvalidOperationException("Audit sink circuit breaker is open."), ct).ConfigureAwait(false);
         return;
      }

      Exception? lastException = null;
      var attempts = Math.Max(1, _options.MaxRetries + 1);
      var completedOutcome = false;

      try
      {
         for (var attempt = 0; attempt < attempts; attempt++)
         {
            try
            {
               await _primary.WriteBatchAsync(records, ct).ConfigureAwait(false);
               RecordSuccess();
               completedOutcome = true;
               return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
               lastException = ex;
               _options.OnError?.Invoke(_options.SinkName, ex);

               if (attempt < attempts - 1)
               {
                  _options.OnRetry?.Invoke(_options.SinkName, attempt + 1);
                  await DelayRetryAsync(attempt, ct).ConfigureAwait(false);
               }
            }
         }

         RecordFailure();
         completedOutcome = true;
         await SpillOrThrowAsync(records, lastException!, ct).ConfigureAwait(false);
      }
      finally
      {
         if (isHalfOpenProbe && !completedOutcome)
         {
            ReleaseHalfOpenProbe();
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      if (_primary is IAuditFlushableSink flushablePrimary)
      {
         await flushablePrimary.FlushAsync(ct).ConfigureAwait(false);
      }

      if (_fallbackWal is not null)
      {
         await _fallbackWal.FlushAsync(ct).ConfigureAwait(false);
      }
   }

   /// <summary>
   /// Replays all records spilled to the local disk WAL back into the primary sink and removes replayed WAL files.
   /// </summary>
   public async ValueTask<int> ReplayFallbackAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (_fallbackWal is null)
      {
         return 0;
      }

      try
      {
         await _replayGate.WaitAsync(ct).ConfigureAwait(false);
      }
      catch (ObjectDisposedException)
      {
         ObjectDisposedException.ThrowIf(true, this);
      }

      try
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

         var spillGenBefore = Volatile.Read(ref _walSpillGeneration);
         var sealedFiles = await _fallbackWal.RotateAndSnapshotClosedSegmentsAsync(ct).ConfigureAwait(false);

         if (sealedFiles.Count == 0)
         {
            return 0;
         }

         var totalReplayed = 0;

         for (var i = 0; i < sealedFiles.Count; i++)
         {
            var file = sealedFiles[i];
            var (records, corruptLineCount) = await FileAuditSink.ReadFilesWithStatusAsync([file], ct).ConfigureAwait(false);

            if (records.Count > 0)
            {
               for (var offset = 0; offset < records.Count; offset += ReplayChunkSize)
               {
                  var chunkSize = Math.Min(ReplayChunkSize, records.Count - offset);
                  var chunk = offset == 0 && chunkSize == records.Count
                     ? records
                     : records.GetRange(offset, chunkSize);

                  await _primary.WriteBatchAsync(chunk, ct).ConfigureAwait(false);
               }

               totalReplayed += records.Count;
            }

            if (corruptLineCount > 0)
            {
               _options.OnError?.Invoke(
                  _options.SinkName,
                  new InvalidDataException($"Quarantined WAL segment '{Path.GetFileName(file)}' containing {corruptLineCount} unparseable line(s)."));

               await _fallbackWal.QuarantineFileAsync(file, ct).ConfigureAwait(false);
            }
            else
            {
               await _fallbackWal.DeleteFilesAsync([file], ct).ConfigureAwait(false);
            }
         }

         if (totalReplayed > 0 && Volatile.Read(ref _walSpillGeneration) == spillGenBefore)
         {
            RecordSuccess();
         }

         return totalReplayed;
      }
      finally
      {
         try
         {
            _replayGate.Release();
         }
         catch (ObjectDisposedException)
         {
            // ignored
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      Task? spillDrainTask = null;

      using (_circuitGate.EnterScope())
      {
         if (Interlocked.Exchange(ref _disposed, 1) != 0)
         {
            return;
         }

         if (_activeSpills > 0)
         {
            _spillsDrained ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            spillDrainTask = _spillsDrained.Task;
         }
      }

      if (spillDrainTask is not null)
      {
         await spillDrainTask.ConfigureAwait(false);
      }

      await _replayGate.WaitAsync().ConfigureAwait(false);

      try
      {
         if (_fallbackWal is not null)
         {
            await _fallbackWal.DisposeAsync().ConfigureAwait(false);
         }
      }
      finally
      {
         _replayGate.Release();
         _replayGate.Dispose();
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      Task? spillDrainTask = null;

      using (_circuitGate.EnterScope())
      {
         if (Interlocked.Exchange(ref _disposed, 1) != 0)
         {
            return;
         }

         if (_activeSpills > 0)
         {
            _spillsDrained ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            spillDrainTask = _spillsDrained.Task;
         }
      }

      spillDrainTask?.GetAwaiter().GetResult();

      _replayGate.Wait();

      try
      {
         _fallbackWal?.Dispose();
      }
      finally
      {
         _replayGate.Release();
         _replayGate.Dispose();
      }
   }

   private bool TryAcquirePrimaryExecution(out bool isHalfOpenProbe)
   {
      using (_circuitGate.EnterScope())
      {
         var now = _options.TimeProvider.GetUtcNow();

         if (now < _circuitOpenUntilUtc)
         {
            isHalfOpenProbe = false;
            return false;
         }

         var threshold = Math.Max(1, _options.CircuitBreakerFailureThreshold);

         if (_consecutiveFailures >= threshold)
         {
            if (_halfOpenProbeInFlight)
            {
               isHalfOpenProbe = false;
               return false;
            }

            _halfOpenProbeInFlight = true;
            isHalfOpenProbe = true;
            return true;
         }

         isHalfOpenProbe = false;
         return true;
      }
   }

   private void ReleaseHalfOpenProbe()
   {
      using (_circuitGate.EnterScope())
      {
         _halfOpenProbeInFlight = false;
      }
   }

   private void RecordSuccess()
   {
      using (_circuitGate.EnterScope())
      {
         _consecutiveFailures = 0;
         _circuitOpenUntilUtc = DateTimeOffset.MinValue;
         _halfOpenProbeInFlight = false;
      }
   }

   private void RecordFailure()
   {
      using (_circuitGate.EnterScope())
      {
         _halfOpenProbeInFlight = false;
         _consecutiveFailures++;

         if (_consecutiveFailures >= Math.Max(1, _options.CircuitBreakerFailureThreshold))
         {
            _circuitOpenUntilUtc = _options.TimeProvider.GetUtcNow() + _options.CircuitBreakerOpenDuration;
         }
      }
   }

   private async ValueTask DelayRetryAsync(int attempt, CancellationToken ct)
   {
      if (_options.BaseRetryDelay <= TimeSpan.Zero)
      {
         return;
      }

      var multiplier = 1 << Math.Min(attempt, 6);
      var delay = TimeSpan.FromMilliseconds(_options.BaseRetryDelay.TotalMilliseconds * multiplier);
      await Task.Delay(delay, _options.TimeProvider, ct).ConfigureAwait(false);
   }

   private async ValueTask SpillOrThrowAsync(
      IReadOnlyList<AuditRecord> records,
      Exception cause,
      CancellationToken ct)
   {
      if (_fallbackWal is not null)
      {
         using (_circuitGate.EnterScope())
         {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            _activeSpills++;
         }

         try
         {
            Interlocked.Increment(ref _walSpillGeneration);
            await _fallbackWal.WriteBatchAsync(records, ct).ConfigureAwait(false);
            _options.OnFallbackSpill?.Invoke(cause);
            return;
         }
         finally
         {
            TaskCompletionSource? signal = null;

            using (_circuitGate.EnterScope())
            {
               _activeSpills--;

               if (_activeSpills == 0 && _spillsDrained is not null)
               {
                  signal = _spillsDrained;
                  _spillsDrained = null;
               }
            }

            signal?.TrySetResult();
         }
      }

      throw cause;
   }
}
