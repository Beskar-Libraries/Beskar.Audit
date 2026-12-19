using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed record ProtectedNestedDetail(
   [property: AuditPersonalData] string SecretEmail,
   [property: AuditRedact(AuditRedactionMode.Last4)] string CardLast4,
   [property: AuditHash] string DeviceFingerprint);
