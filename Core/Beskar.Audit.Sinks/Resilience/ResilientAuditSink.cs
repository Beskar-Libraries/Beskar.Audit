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
   private readonly IAuditSink _primary;
   private readonly ResilientAuditSinkOptions _options;
   private readonly FileAuditSink? _fallbackWal;
   private readonly Lock _circuitGate = new();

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
               var multiplier = 1 << Math.Min(attempt, 6);
               var delay = TimeSpan.FromMilliseconds(_options.BaseRetryDelay.TotalMilliseconds * multiplier);
               await Task.Delay(delay, ct).ConfigureAwait(false);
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
               var multiplier = 1 << Math.Min(attempt, 6);
               var delay = TimeSpan.FromMilliseconds(_options.BaseRetryDelay.TotalMilliseconds * multiplier);
               await Task.Delay(delay, ct).ConfigureAwait(false);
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
      if (_fallbackWal is null)
      {
         return 0;
      }

      var files = _fallbackWal.GetLogFiles();

      if (files.Count == 0)
      {
         return 0;
      }

      var records = new List<AuditRecord>();
      var query = new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      await foreach (var record in _fallbackWal.QueryAsync(query, ct).ConfigureAwait(false))
      {
         records.Add(record);
      }

      if (records.Count == 0)
      {
         await _fallbackWal.DeleteFilesAsync(files, ct).ConfigureAwait(false);
         return 0;
      }

      await _primary.WriteBatchAsync(records, ct).ConfigureAwait(false);
      RecordSuccess();

      await _fallbackWal.DeleteFilesAsync(files, ct).ConfigureAwait(false);
      return records.Count;
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      if (_fallbackWal is not null)
      {
         await _fallbackWal.DisposeAsync().ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _fallbackWal?.Dispose();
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
