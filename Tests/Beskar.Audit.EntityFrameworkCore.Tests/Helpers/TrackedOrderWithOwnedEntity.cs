using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TrackedOrderWithOwnedEntity : IAuditTrackedEntity
{
   public string Id { get; set; } = string.Empty;

   public string TenantId { get; set; } = string.Empty;

   public TrackedEmailCode ContactCode { get; set; }

   public OwnedAddress ShippingAddress { get; set; } = new();

   public string AuditScopeType => "order";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => Id;
}
