using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Tests.Helpers;

[AuditDiff("core.profile.diff", Version = 1, Category = "core", Severity = AuditSeverity.Info, ScopeType = "guild")]
public sealed partial record SampleCoreDiff(
   string DisplayName,
   int Level,
   [AuditPersonalData] string ContactEmail);
