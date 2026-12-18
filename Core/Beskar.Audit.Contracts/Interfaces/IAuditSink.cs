using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Persistence or streaming destination for recorded audit entries.
/// </summary>
public interface IAuditSink
{
   /// <summary>Writes a single audit record to the sink.</summary>
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default);

   /// <summary>Writes a batch of audit records to the sink.</summary>
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ct.ThrowIfCancellationRequested();

      for (var i = 0; i < records.Count; i++)
      {
         ct.ThrowIfCancellationRequested();
         await WriteAsync(records[i], ct).ConfigureAwait(false);
      }
   }
}
