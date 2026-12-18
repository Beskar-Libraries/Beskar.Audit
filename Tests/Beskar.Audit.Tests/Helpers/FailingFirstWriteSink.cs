using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class FailingFirstWriteSink(IAuditSink inner, int failCount = 1) : IAuditSink
{
   private int _remainingFailures = failCount;

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      if (Interlocked.Decrement(ref _remainingFailures) >= 0)
      {
         throw new IOException("Simulated sink write failure.");
      }

      return inner.WriteAsync(record, ct);
   }
}
