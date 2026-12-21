using System.ComponentModel.DataAnnotations;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class ConcurrencyTrackedEntity : IAuditTrackedEntity
{
   public string Id { get; set; } = string.Empty;

   public string TenantId { get; set; } = string.Empty;

   public string Title { get; set; } = string.Empty;

   public decimal Amount { get; set; }

   [AuditIgnore]
   public long LastTouchedTick { get; set; }

   [ConcurrencyCheck]
   public int RowVersion { get; set; }

   public string AuditScopeType => "tenant";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => Id;
}
