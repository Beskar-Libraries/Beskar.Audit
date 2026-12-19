using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("upcast.scenario.event", Version = 2, Template = "Upcasted {Title} ({Level})")]
[AuditTemplate("de", "Aktualisiert {Title} ({Level})")]
public readonly partial record struct VersionedUpcastEvent(string Title, int Level);
