using System.Collections.Concurrent;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class GatedAsyncAuditSink(
   Func<AuditRecord, int, CancellationToken, Task> onWrite) : IAuditSink
{
   private int _callIndex;

   public ConcurrentQueue<AuditRecord> Received { get; } = new();

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      var index = Interlocked.Increment(ref _callIndex);
      await onWrite(record, index, ct).ConfigureAwait(false);
      Received.Enqueue(record);
   }
}
