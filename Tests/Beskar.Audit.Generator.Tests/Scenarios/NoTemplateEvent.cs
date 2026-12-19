using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("i18n.scenario.notemplate")]
public readonly partial record struct NoTemplateEvent(string Actor, int Amount);
