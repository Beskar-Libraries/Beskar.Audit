using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class FlakyOutboxSink : IAuditSink
{
   private readonly List<AuditRecord> _delivered = [];

   public bool ShouldFail { get; set; }

   public IReadOnlyList<AuditRecord> Delivered => _delivered;

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      if (ShouldFail)
      {
         throw new IOException("Downstream sink unavailable.");
      }

      _delivered.Add(record);
      return ValueTask.CompletedTask;
   }
}
