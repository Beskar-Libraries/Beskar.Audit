using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class TimeoutThrowingAuditSink : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => throw new TaskCanceledException("Simulated HTTP client timeout.");
}
