using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.Example.EntityFrameworkCore.Entities;

public sealed class WorkspaceEntity : IAuditTrackedEntity
{
   public Guid Id { get; set; }

   public string TenantId { get; set; } = string.Empty;

   [AuditPropertyName("workspaceName")]
   public string Name { get; set; } = string.Empty;

   public int SeatLimit { get; set; }

   [AuditRedact(AuditRedactionMode.Email)]
   public string BillingEmail { get; set; } = string.Empty;

   [AuditHash]
   public string WebhookSecret { get; set; } = string.Empty;

   [AuditPersonalData]
   public string OwnerFullName { get; set; } = string.Empty;

   [AuditIgnore]
   public string ConcurrencyScratch { get; set; } = string.Empty;

   public string AuditScopeType => "tenant";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => Id.ToString("D");

   public string? AuditSubjectId => "owner-" + TenantId;

   public string? AuditCategory => "workspaces";
}
