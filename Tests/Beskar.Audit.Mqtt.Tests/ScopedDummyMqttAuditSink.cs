using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Mqtt.Tests;

internal sealed class ScopedDummyMqttAuditSink : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => ValueTask.CompletedTask;

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
      => ValueTask.CompletedTask;
}
