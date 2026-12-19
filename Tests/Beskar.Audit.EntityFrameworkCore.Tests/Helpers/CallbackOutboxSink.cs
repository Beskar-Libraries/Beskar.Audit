using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CallbackOutboxSink(Func<AuditRecord, CancellationToken, ValueTask> onWrite) : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => onWrite(record, ct);
}
