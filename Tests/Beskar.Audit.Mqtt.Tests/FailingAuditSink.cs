using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Mqtt.Tests;

internal sealed class FailingAuditSink(string errorMessage = "Simulated sink failure") : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => ValueTask.FromException(new InvalidOperationException(errorMessage));

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
      => ValueTask.FromException(new InvalidOperationException(errorMessage));
}
