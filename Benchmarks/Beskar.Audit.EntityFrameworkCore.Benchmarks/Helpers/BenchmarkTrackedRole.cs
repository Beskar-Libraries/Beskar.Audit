using System.Globalization;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Benchmarks.Helpers;

public sealed class BenchmarkTrackedRole : IAuditTrackedEntity
{
   public int Id { get; set; }

   public string GuildId { get; set; } = string.Empty;

   public string Name { get; set; } = string.Empty;

   [AuditRedact]
   public string WebhookSecret { get; set; } = string.Empty;

   public string AuditScopeType => "guild";

   public string AuditScopeId => GuildId;

   public string AuditTargetId => Id.ToString(CultureInfo.InvariantCulture);
}
