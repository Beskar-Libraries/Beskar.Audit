using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.pii.nonstring", Template = "User {UserId}")]
[AuditTemplate("de", "Benutzer {UserId}")]
public readonly partial record struct NonStringPersonalDataEvent(
   [property: AuditSubject] string UserId,
   [property: AuditPersonalData] DateOnly BirthDate);
