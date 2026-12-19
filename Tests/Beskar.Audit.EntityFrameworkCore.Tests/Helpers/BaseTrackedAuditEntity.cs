using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public abstract class BaseTrackedAuditEntity : IAuditTrackedEntity
{
   public string Id { get; set; } = string.Empty;

   public string TenantId { get; set; } = string.Empty;

   [AuditPropertyName("baseTitle")]
   public string Name { get; set; } = string.Empty;

   [AuditIgnore]
   public string BaseScratch { get; set; } = string.Empty;

   [AuditRedact(AuditRedactionMode.Full, Mask = "[BASE-MASK]")]
   public string BaseSecret { get; set; } = string.Empty;

   public string AuditScopeType => "hierarchy";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => Id;
}
