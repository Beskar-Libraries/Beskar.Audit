using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditDiff("guild.settings.updated", Version = 1, Category = "guild", Severity = AuditSeverity.Warning, ScopeType = "guild")]
public sealed partial record SampleGuildSettings(
   string Name,
   int MaxMembers,
   string[] Tags,
   HashSet<string> Features,
   Dictionary<string, int> Quotas,
   [AuditRedact] string WebhookSecret,
   [AuditHash] string IntegrationKey,
   [AuditPersonalData] string OwnerEmail,
   [AuditIgnore] string CachedEtag);
