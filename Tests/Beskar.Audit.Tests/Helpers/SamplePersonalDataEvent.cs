using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Tests.Helpers;

[AuditEvent("privacy.profile.updated", Version = 1, Category = "privacy", Severity = AuditSeverity.Notice, Template = "{ActorId} updated profile for {TargetId}")]
public readonly partial record struct SamplePersonalDataEvent(
   [AuditScope("tenant")] string TenantId,
   [AuditActor] string ActorId,
   [AuditTarget, AuditSubject] string TargetId,
   [AuditPersonalData] string Email,
   [AuditPersonalData] string FullName,
   string Plan);
