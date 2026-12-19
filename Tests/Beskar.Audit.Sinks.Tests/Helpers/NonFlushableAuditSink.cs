using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class NonFlushableAuditSink : IAuditSink
{
   private readonly Lock _lock = new();
   private readonly List<AuditRecord> _written = [];

   public int Count
   {
      get
      {
         using (_lock.EnterScope())
         {
            return _written.Count;
         }
      }
   }

   public IReadOnlyList<AuditRecord> Snapshot()
   {
      using (_lock.EnterScope())
      {
         return [.. _written];
      }
   }

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      using (_lock.EnterScope())
      {
         _written.Add(record);
      }

      return ValueTask.CompletedTask;
   }

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      using (_lock.EnterScope())
      {
         for (var i = 0; i < records.Count; i++)
         {
            _written.Add(records[i]);
         }
      }

      return ValueTask.CompletedTask;
   }
}
