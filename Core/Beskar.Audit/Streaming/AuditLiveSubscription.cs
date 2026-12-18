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

      if (scopeFilter.HasValue)
      {
         var filter = scopeFilter.Value;

         if (filter.IsGlobal)
         {
            return record.ScopeKey.IsGlobal;
         }

         if (!string.Equals(record.ScopeId, filter.ScopeId, StringComparison.Ordinal))
         {
            return false;
         }

         if (!string.IsNullOrEmpty(filter.ScopeType)
            && !string.Equals(record.ScopeType, filter.ScopeType, StringComparison.OrdinalIgnoreCase))
         {
            return false;
         }
      }

      return true;
   }
}
