using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Example.EntityFrameworkCore.Sinks;

public sealed class ConsoleSiemSink : IAuditSink
{
   public int DeliveredCount { get; private set; }

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      DeliveredCount++;
      Console.WriteLine($"  [Outbox -> SIEM] #{record.ScopeSequence.Value} {record.EventCode} | {record.Message}");
      return ValueTask.CompletedTask;
   }
}
