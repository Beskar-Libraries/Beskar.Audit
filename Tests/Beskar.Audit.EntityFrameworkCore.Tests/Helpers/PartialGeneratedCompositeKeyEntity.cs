using System.Globalization;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class PartialGeneratedCompositeKeyEntity : IAuditTrackedEntity
{
   public string TenantId { get; set; } = string.Empty;

   public int GeneratedPart { get; set; }

   public string Description { get; set; } = string.Empty;

   public string AuditScopeType => "tenant";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => string.Create(CultureInfo.InvariantCulture, $"{TenantId}:{GeneratedPart}");
}
