using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Mqtt.Tests;

internal sealed class CallbackAuditSink(Func<IReadOnlyList<AuditRecord>, CancellationToken, ValueTask> onBatch) : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => onBatch([record], ct);

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
      => onBatch(records, ct);
}
