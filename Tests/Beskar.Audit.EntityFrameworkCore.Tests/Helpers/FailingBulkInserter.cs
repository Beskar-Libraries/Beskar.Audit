using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class FailingBulkInserter(Func<int, Exception?> exceptionFactory) : IEfCoreAuditBulkInserter
{
   private int _attempts;

   public int Attempts => Volatile.Read(ref _attempts);

   public ValueTask BulkInsertAsync(
      DbContext db,
      IReadOnlyList<AuditEntryEntity> entries,
      IReadOnlyList<AuditOutboxEntity>? outboxRows,
      CancellationToken ct = default)
   {
      var attempt = Interlocked.Increment(ref _attempts);
      var ex = exceptionFactory(attempt);

      if (ex is not null)
      {
         throw ex;
      }

      return ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows, ct);
   }
}
