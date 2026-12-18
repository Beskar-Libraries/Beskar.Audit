using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("complex.payload.recorded", Category = "complex", Severity = AuditSeverity.Info, Template = "Complex {Label}")]
public sealed partial record class ComplexPayloadEvent(
   [AuditScope("tenant")] string TenantId,
   string Label,
   DateOnly EventDate,
   TimeOnly EventTime,
   TimeSpan Elapsed,
   AuditSeverity NestedSeverity,
   CustomTagId Tag,
   int? OptionalCount,
   string[] Items,
   List<int> Numbers,
   HashSet<string> Flags,
   Dictionary<string, int> Counters,
   NestedAuditPayload? Detail);
