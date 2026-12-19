using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("i18n.scenario.placeholderonly", Template = "{Actor}")]
[AuditTemplate("de", "{Actor}")]
public readonly partial record struct PlaceholderOnlyTemplateEvent(string Actor);
