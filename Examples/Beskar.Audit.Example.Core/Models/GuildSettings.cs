using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Core.Models;

[AuditDiff("guild.settings.updated", Category = "guild", Severity = AuditSeverity.Notice, ScopeType = "guild")]
public readonly partial record struct GuildSettings(
   string Name,
   int MaxMembers,
   bool VerificationRequired,
   [property: AuditPersonalData] string OwnerEmail,
   [property: AuditIgnore] string InternalEtag);
