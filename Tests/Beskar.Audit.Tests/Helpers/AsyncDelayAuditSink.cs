using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class AsyncDelayAuditSink : IAuditFlushableSink
{
   public bool ThrowSync { get; set; }

   public bool ThrowAsync { get; set; }

   public int FlushCount { get; private set; }

   public List<AuditRecord> Records { get; } = [];

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      if (ThrowSync)
      {
         throw new IOException("Sync sink failure.");
      }

      return WriteAsyncCore(record);
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      await Task.Yield();

      for (var i = 0; i < records.Count; i++)
      {
         Records.Add(records[i]);
      }
   }

   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      await Task.Yield();
      FlushCount++;
   }

   private async ValueTask WriteAsyncCore(AuditRecord record)
   {
      await Task.Yield();

      if (ThrowAsync)
      {
         throw new IOException("Async sink failure.");
      }

      Records.Add(record);
   }
}
