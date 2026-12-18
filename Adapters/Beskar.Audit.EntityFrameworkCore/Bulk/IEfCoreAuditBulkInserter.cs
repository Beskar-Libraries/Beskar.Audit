using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Bulk;

/// <summary>
/// Pluggable high-throughput bulk inserter executed inside an active EF Core database transaction
/// to bypass change-tracker and per-row command overhead.
/// </summary>
public interface IEfCoreAuditBulkInserter
{
   /// <summary>
   /// Inserts a batch of <see cref="AuditEntryEntity"/> rows and optional <see cref="AuditOutboxEntity"/> rows
   /// using the connection and active transaction of <paramref name="db"/>.
   /// </summary>
   public ValueTask BulkInsertAsync(
      DbContext db,
      IReadOnlyList<AuditEntryEntity> entries,
      IReadOnlyList<AuditOutboxEntity>? outboxRows,
      CancellationToken ct = default);
}
