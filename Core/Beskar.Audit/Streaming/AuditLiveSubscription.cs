using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Streaming;

internal sealed class AuditLiveSubscription(
   Channel<AuditRecord> channel,
   AuditScopeKey? scopeFilter,
   AuditSeverity? minSeverity)
{
   public Channel<AuditRecord> Channel { get; } = channel;

   public bool Matches(AuditRecord record)
   {
      if (minSeverity.HasValue && record.Severity < minSeverity.Value)
      {
         return false;
      }

      if (scopeFilter.HasValue && !record.ScopeKey.Equals(scopeFilter.Value))
      {
         return false;
      }

      return true;
   }
}
