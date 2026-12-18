using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Routing;

/// <summary>
/// Fans out every audit record and batch across multiple sinks with configurable <see cref="AuditFailurePolicy"/> isolation.
/// </summary>
public sealed class CompositeAuditSink : IAuditFlushableSink
{
   private readonly IAuditSink[] _sinks;
   private readonly AuditFailurePolicy _failurePolicy;
   private readonly IAuditSink? _fallbackSink;
   private readonly Action<Exception, IAuditSink>? _onError;

   /// <summary>Creates a composite fan-out sink targeting <paramref name="sinks"/>.</summary>
   public CompositeAuditSink(
      IEnumerable<IAuditSink> sinks,
      AuditFailurePolicy failurePolicy = AuditFailurePolicy.Throw,
      IAuditSink? fallbackSink = null,
      Action<Exception, IAuditSink>? onError = null)
   {
      ArgumentNullException.ThrowIfNull(sinks);

      _sinks = MaterializeSinks(sinks);
      _failurePolicy = failurePolicy;
      _fallbackSink = fallbackSink;
      _onError = onError;
   }

   /// <summary>Creates a fail-closed composite fan-out sink targeting <paramref name="sinks"/>.</summary>
   public CompositeAuditSink(params IAuditSink[] sinks)
      : this(sinks, AuditFailurePolicy.Throw, null, null)
   {
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      for (var i = 0; i < _sinks.Length; i++)
      {
         var sink = _sinks[i];

         try
         {
            await sink.WriteAsync(record, ct).ConfigureAwait(false);
         }
         catch (Exception ex) when ((ex is not OperationCanceledException || !ct.IsCancellationRequested) && _failurePolicy != AuditFailurePolicy.Throw)
         {
            _onError?.Invoke(ex, sink);

            if (_failurePolicy == AuditFailurePolicy.Fallback && _fallbackSink is not null)
            {
               await _fallbackSink.WriteAsync(record, ct).ConfigureAwait(false);
            }
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < _sinks.Length; i++)
      {
         var sink = _sinks[i];

         try
         {
            await sink.WriteBatchAsync(records, ct).ConfigureAwait(false);
         }
         catch (Exception ex) when ((ex is not OperationCanceledException || !ct.IsCancellationRequested) && _failurePolicy != AuditFailurePolicy.Throw)
         {
            _onError?.Invoke(ex, sink);

            if (_failurePolicy == AuditFailurePolicy.Fallback && _fallbackSink is not null)
            {
               await _fallbackSink.WriteBatchAsync(records, ct).ConfigureAwait(false);
            }
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      for (var i = 0; i < _sinks.Length; i++)
      {
         if (_sinks[i] is IAuditFlushableSink flushable)
         {
            await flushable.FlushAsync(ct).ConfigureAwait(false);
         }
      }

      if (_fallbackSink is IAuditFlushableSink flushableFallback)
      {
         await flushableFallback.FlushAsync(ct).ConfigureAwait(false);
      }
   }

   private static IAuditSink[] MaterializeSinks(IEnumerable<IAuditSink> sinks)
   {
      var list = new List<IAuditSink>();

      foreach (var sink in sinks)
      {
         ArgumentNullException.ThrowIfNull(sink);
         list.Add(sink);
      }

      return list.Count == 0 ? [] : [.. list];
   }
}
