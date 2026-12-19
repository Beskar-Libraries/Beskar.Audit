using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class DelegateAuditSink(
   Func<AuditRecord, CancellationToken, ValueTask> writeAsync,
   Func<IReadOnlyList<AuditRecord>, CancellationToken, ValueTask>? writeBatchAsync = null) : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => writeAsync(record, ct);

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      if (writeBatchAsync is not null)
      {
         await writeBatchAsync(records, ct).ConfigureAwait(false);
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         await writeAsync(records[i], ct).ConfigureAwait(false);
      }
   }
}
