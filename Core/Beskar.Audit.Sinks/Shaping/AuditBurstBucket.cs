using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Shaping;

internal sealed class AuditBurstBucket(AuditRecord template, DateTimeOffset windowStartUtc)
{
   public AuditRecord Template { get; set; } = template;

   public DateTimeOffset WindowStartUtc { get; set; } = windowStartUtc;

   public DateTimeOffset LastSeenUtc { get; set; } = windowStartUtc;

   public long SuppressedCount { get; set; }
}
