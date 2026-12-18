using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CapturingBulkInserter : IEfCoreAuditBulkInserter
{
   public int CallCount { get; private set; }

   public int TotalEntries { get; private set; }

   public int TotalOutboxRows { get; private set; }

   public ValueTask BulkInsertAsync(
      DbContext db,
      IReadOnlyList<AuditEntryEntity> entries,
      IReadOnlyList<AuditOutboxEntity>? outboxRows,
      CancellationToken ct = default)
   {
      CallCount++;
      TotalEntries += entries.Count;
      TotalOutboxRows += outboxRows?.Count ?? 0;

      return ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows, ct);
   }
}
