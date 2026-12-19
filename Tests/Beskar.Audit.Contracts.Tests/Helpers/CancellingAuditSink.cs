using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Tests.Helpers;

public sealed class CancellingAuditSink(CancellationTokenSource cts, int cancelAfterWrites) : IAuditSink
{
   public List<AuditRecord> Received { get; } = [];

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      Received.Add(record);

      if (Received.Count >= cancelAfterWrites)
      {
         cts.Cancel();
      }

      return ValueTask.CompletedTask;
   }
}
