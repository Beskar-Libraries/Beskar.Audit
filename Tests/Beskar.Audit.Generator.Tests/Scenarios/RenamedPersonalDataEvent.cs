using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.pii.renamed", Template = "User {UserId} ({MemberEmail})")]
[AuditTemplate("de", "Benutzer {UserId} ({MemberEmail})")]
public readonly partial record struct RenamedPersonalDataEvent(
   [property: AuditSubject] string UserId,
   [property: AuditPersonalData, AuditPropertyName("member_email")] string MemberEmail);
