using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class CustomFlushableSink(
   Func<CancellationToken, ValueTask>? onFlush = null,
   Func<AuditRecord, CancellationToken, ValueTask>? onWrite = null) : IAuditFlushableSink
{
   public int FlushCalls { get; private set; }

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

   public ValueTask FlushAsync(CancellationToken ct = default)
   {
      FlushCalls++;
      return onFlush is not null ? onFlush(ct) : ValueTask.CompletedTask;
   }
}
