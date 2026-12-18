using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Sinks.Internal;

internal static class AuditOverflowPolicyMapper
{
   public static BoundedChannelFullMode ToChannelFullMode(AuditOverflowPolicy policy)
      => policy switch
      {
         AuditOverflowPolicy.DropOldest => BoundedChannelFullMode.DropOldest,
         AuditOverflowPolicy.DropNewest => BoundedChannelFullMode.DropNewest,
         AuditOverflowPolicy.DropWrite => BoundedChannelFullMode.DropWrite,
         _ => BoundedChannelFullMode.Wait
      };
}
