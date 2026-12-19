using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Routing;

/// <summary>
/// Wraps an <see cref="IAuditSink"/> with a routing predicate (for example, forwarding only <c>Warning+</c> to a SIEM sink).
/// </summary>
public sealed class FilteredAuditSink(
   IAuditSink inner,
   Func<AuditRecord, bool> predicate) : IAuditFlushableSink
{
   private readonly IAuditSink _inner = inner ?? throw new ArgumentNullException(nameof(inner));
   private readonly Func<AuditRecord, bool> _predicate = predicate ?? throw new ArgumentNullException(nameof(predicate));

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      return _predicate(record) ? _inner.WriteAsync(record, ct) : ValueTask.CompletedTask;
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

      List<AuditRecord>? filtered = null;
      var matchedCount = 0;
      var skippedAny = false;

      for (var i = 0; i < records.Count; i++)
      {
         var record = records[i];

         if (_predicate(record))
         {
            matchedCount++;

            if (skippedAny && filtered is null)
            {
               filtered = new List<AuditRecord>(records.Count - i);
            }

            filtered?.Add(record);
         }
         else
         {
            skippedAny = true;

            if (filtered is null && matchedCount > 0)
            {
               filtered = new List<AuditRecord>(records.Count - 1);

               for (var k = 0; k < i; k++)
               {
                  filtered.Add(records[k]);
               }
            }
         }
      }

      if (matchedCount == 0)
      {
         return ValueTask.CompletedTask;
      }

      if (filtered is null)
      {
         return _inner.WriteBatchAsync(records, ct);
      }

      return _inner.WriteBatchAsync(filtered, ct);
   }

   /// <inheritdoc />
   public ValueTask FlushAsync(CancellationToken ct = default)
      => _inner is IAuditFlushableSink flushable ? flushable.FlushAsync(ct) : ValueTask.CompletedTask;
}
