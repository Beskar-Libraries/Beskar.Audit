using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class SimpleTestSink : IAuditSink
{
   public List<AuditRecord> Received { get; } = [];

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      Received.Add(record);
      return ValueTask.CompletedTask;
   }
}
