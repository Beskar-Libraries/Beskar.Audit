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

      if (IsCircuitOpen)
      {
         await SpillOrThrowAsync([record], new InvalidOperationException("Audit sink circuit breaker is open."), ct).ConfigureAwait(false);
         return;
      }

      Exception? lastException = null;
      var attempts = Math.Max(1, _options.MaxRetries + 1);

      for (var attempt = 0; attempt < attempts; attempt++)
      {
         try
         {
            await _primary.WriteAsync(record, ct).ConfigureAwait(false);
            RecordSuccess();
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
      await SpillOrThrowAsync([record], lastException!, ct).ConfigureAwait(false);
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

      if (IsCircuitOpen)
      {
         await SpillOrThrowAsync(records, new InvalidOperationException("Audit sink circuit breaker is open."), ct).ConfigureAwait(false);
         return;
      }

      Exception? lastException = null;
      var attempts = Math.Max(1, _options.MaxRetries + 1);

      for (var attempt = 0; attempt < attempts; attempt++)
      {
         try
         {
            await _primary.WriteBatchAsync(records, ct).ConfigureAwait(false);
            RecordSuccess();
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
      await SpillOrThrowAsync(records, lastException!, ct).ConfigureAwait(false);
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

         var sealedFiles = await _fallbackWal.RotateAndSnapshotClosedSegmentsAsync(ct).ConfigureAwait(false);

         if (sealedFiles.Count == 0)
         {
            return 0;
         }

         var totalReplayed = 0;

         for (var i = 0; i < sealedFiles.Count; i++)
         {
            var file = sealedFiles[i];
            var records = await FileAuditSink.ReadFilesAsync([file], ct).ConfigureAwait(false);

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

            await _fallbackWal.DeleteFilesAsync([file], ct).ConfigureAwait(false);
         }

         if (totalReplayed > 0)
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
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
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
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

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

   private void RecordSuccess()
   {
      using (_circuitGate.EnterScope())
      {
         _consecutiveFailures = 0;
         _circuitOpenUntilUtc = DateTimeOffset.MinValue;
      }
   }

   private void RecordFailure()
   {
      using (_circuitGate.EnterScope())
      {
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
         await _fallbackWal.WriteBatchAsync(records, ct).ConfigureAwait(false);
         _options.OnFallbackSpill?.Invoke(cause);
         return;
      }

      throw cause;
   }
}
