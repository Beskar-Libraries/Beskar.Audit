using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CompositeKeyTrackedEntity : IAuditTrackedEntity
{
   public string TenantId { get; set; } = string.Empty;

   public string LocalKey { get; set; } = string.Empty;

   public string Label { get; set; } = string.Empty;

   public string AuditScopeType => "tenant";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => TenantId + ":" + LocalKey;
}
