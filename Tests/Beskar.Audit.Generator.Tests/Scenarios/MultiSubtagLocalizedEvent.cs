using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("i18n.scenario.multisubtag", Template = "EN {Actor}")]
[AuditTemplate("de", "DE {Actor}")]
[AuditTemplate("zh", "ZH {Actor}")]
[AuditTemplate("zh-Hant", "ZH-HANT {Actor}")]
public readonly partial record struct MultiSubtagLocalizedEvent(string Actor);
