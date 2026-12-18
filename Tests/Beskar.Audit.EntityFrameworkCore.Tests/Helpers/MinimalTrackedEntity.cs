using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class MinimalTrackedEntity : IAuditTrackedEntity
{
   public Guid Id { get; set; }

   public string Name { get; set; } = string.Empty;

   public string AuditScopeType => "mini";

   public string AuditScopeId => "m-1";

   public string AuditTargetId => Id.ToString("D");
}
