using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("i18n.scenario.edgesyntax", Template = "Close}} Quad={{{{Actor}}}} Fmt={Amount:C} Count={Count} Actor={Actor}")]
[AuditTemplate("de", "Zu}} Quad={{{{Actor}}}} Fmt={Amount:C} Anzahl={Count} Akteur={Actor}")]
public readonly partial record struct TemplateEdgeSyntaxEvent(string Actor, decimal Amount, int? Count);
