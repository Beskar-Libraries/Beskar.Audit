using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("redact.modes.all", Template = "Full={FullMasked} Email={EmailMasked} Last4={Last4Masked} HashMode={HashModeMasked} Remove={RemovedValue} HashAttr={HashedValue}")]
[AuditTemplate("de", "Voll={FullMasked} Mail={EmailMasked} Letzte4={Last4Masked} HashModus={HashModeMasked} Entfernt={RemovedValue} HashAttr={HashedValue}")]
public readonly partial record struct AllRedactionModesEvent(
   [property: AuditActor, AuditRedact(AuditRedactionMode.Full, Mask = "[HIDDEN]")] string FullMasked,
   [property: AuditTarget, AuditRedact(AuditRedactionMode.Email)] string EmailMasked,
   [property: AuditRedact(AuditRedactionMode.Last4)] string Last4Masked,
   [property: AuditRedact(AuditRedactionMode.Hash)] string HashModeMasked,
   [property: AuditScope("vault"), AuditRedact(AuditRedactionMode.Remove)] string RemovedValue,
   [property: AuditHash] string HashedValue,
   [property: AuditRedact] int RedactedNumber,
   [property: AuditHash] long HashedNumber);
