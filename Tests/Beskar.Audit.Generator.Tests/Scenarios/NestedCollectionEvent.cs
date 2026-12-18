using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.nested.collections", Template = "Groups {Id}")]
[AuditTemplate("de", "Gruppen {Id}")]
public readonly partial record struct NestedCollectionEvent(
   string Id,
   Dictionary<string, List<string>> Groups);
