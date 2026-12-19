using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.mutable.recordstruct", Template = "MutRec {Label}")]
[AuditTemplate("de", "MutRecDE {Label}")]
public partial record struct MutableRecordStructEvent(string Label, int Sequence);
