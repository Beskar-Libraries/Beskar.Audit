using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.triple.brace", Template = "{{{Actor}}}")]
[AuditTemplate("de", "{{{Actor}}}")]
public readonly partial record struct TripleBraceTemplateEvent(string Actor);
