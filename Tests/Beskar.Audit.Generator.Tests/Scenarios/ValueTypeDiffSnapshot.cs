using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditDiff("diff.valuetype.snapshot", Version = 2, Category = "snapshot", Severity = AuditSeverity.Notice, ScopeType = "workspace")]
public readonly partial record struct ValueTypeDiffSnapshot(
   [property: AuditPropertyName("display_title")] string Title,
   int Quota,
   HashSet<string>? Labels,
   List<int>? Buckets,
   [property: AuditRedact(AuditRedactionMode.Remove)] string DroppedSecret,
   [property: AuditPersonalData] string OwnerContact,
   [property: AuditIgnore] string IgnoredToken);
