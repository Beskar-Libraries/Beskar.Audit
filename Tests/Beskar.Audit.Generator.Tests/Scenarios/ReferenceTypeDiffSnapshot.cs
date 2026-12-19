using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditDiff("diff.reftype.snapshot", Version = 3, Category = "snapshot", Severity = AuditSeverity.Warning, ScopeType = "workspace")]
public sealed partial record ReferenceTypeDiffSnapshot(
   [property: AuditPropertyName("profile_name")] string Name,
   HashSet<string>? Roles,
   List<int>? Limits,
   IDictionary<string, string>? Attributes,
   [property: AuditRedact(AuditRedactionMode.Remove)] string TransientSecret,
   [property: AuditPersonalData] string BillingEmail,
   [property: AuditIgnore] string Etag);
