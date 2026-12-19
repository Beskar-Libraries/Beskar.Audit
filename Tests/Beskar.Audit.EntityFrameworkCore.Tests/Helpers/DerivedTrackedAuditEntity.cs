using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class DerivedTrackedAuditEntity : BaseTrackedAuditEntity
{
   [AuditPropertyName("derivedCode")]
   public string Code { get; set; } = string.Empty;

   [AuditIgnore]
   public string DerivedScratch { get; set; } = string.Empty;
}
