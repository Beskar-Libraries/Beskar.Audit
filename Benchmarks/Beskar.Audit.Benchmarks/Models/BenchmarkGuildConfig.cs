using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Benchmarks.Models;

[AuditDiff("guild.config.updated", Category = "settings")]
public sealed partial class BenchmarkGuildConfig
{
   public required string Name { get; set; }

   public int MaxMembers { get; set; }

   public bool RequireMfa { get; set; }

   public List<string> AllowedRegions { get; set; } = [];

   public Dictionary<string, int> RateLimits { get; set; } = new(StringComparer.Ordinal);
}
