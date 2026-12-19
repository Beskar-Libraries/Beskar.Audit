using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class CustomCallbackSink(
   Func<AuditRecord, CancellationToken, ValueTask>? onWrite = null,
   Func<IReadOnlyList<AuditRecord>, CancellationToken, ValueTask>? onWriteBatch = null) : IAuditSink
{
   public List<AuditRecord> Received { get; } = [];

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      if (onWrite is not null)
      {
         return onWrite(record, ct);
      }

      Received.Add(record);
      return ValueTask.CompletedTask;
   }

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      if (onWriteBatch is not null)
      {
         return onWriteBatch(records, ct);
      }

      Received.AddRange(records);
      return ValueTask.CompletedTask;
   }
}
