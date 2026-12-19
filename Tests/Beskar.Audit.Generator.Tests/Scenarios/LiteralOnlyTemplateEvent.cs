using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("i18n.scenario.literalonly", Template = "Static system audit ping")]
[AuditTemplate("de", "Statischer System-Audit-Ping")]
public readonly partial record struct LiteralOnlyTemplateEvent(string Label);
