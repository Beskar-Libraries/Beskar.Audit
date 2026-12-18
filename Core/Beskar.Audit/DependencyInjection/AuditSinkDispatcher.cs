using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.DependencyInjection;

internal sealed class AuditSinkDispatcher(IAuditSink[] sinks) : IAuditSink, IAuditFlushableSink
{
   private readonly IAuditSink[] _sinks = sinks;

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      for (var i = 0; i < _sinks.Length; i++)
      {
         await _sinks[i].WriteAsync(record, ct).ConfigureAwait(false);
      }
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      for (var i = 0; i < _sinks.Length; i++)
      {
         await _sinks[i].WriteBatchAsync(records, ct).ConfigureAwait(false);
      }
   }

   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      for (var i = 0; i < _sinks.Length; i++)
      {
         if (_sinks[i] is IAuditFlushableSink flushable)
         {
            await flushable.FlushAsync(ct).ConfigureAwait(false);
         }
      }
   }
}
