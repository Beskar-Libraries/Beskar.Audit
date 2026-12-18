using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.redact.remove", Template = "Removed {Id}")]
[AuditTemplate("de", "Entfernt {Id}")]
public readonly partial record struct RemovedRedactionEvent(
   string Id,
   [property: AuditRedact(AuditRedactionMode.Remove)] string SecretNote);
