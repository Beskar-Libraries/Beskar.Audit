using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TransientConflictBulkInserter : IEfCoreAuditBulkInserter
{
   private int _attempts;

   public int Attempts => _attempts;

   public ValueTask BulkInsertAsync(
      DbContext db,
      IReadOnlyList<AuditEntryEntity> entries,
      IReadOnlyList<AuditOutboxEntity>? outboxRows,
      CancellationToken ct = default)
   {
      if (Interlocked.Increment(ref _attempts) == 1)
      {
         throw new DbUpdateConcurrencyException("Simulated optimistic concurrency conflict.");
      }

      return ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows, ct);
   }
}
