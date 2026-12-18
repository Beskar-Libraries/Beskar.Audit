using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Tests.Helpers;

[AuditEvent("core.member.updated", Version = 3, Category = "core", Severity = AuditSeverity.Notice, Template = "{ActorId} updated {TargetId}: {Note}")]
[AuditTemplate("de", "{ActorId} aktualisierte {TargetId}: {Note}")]
public readonly partial record struct SampleCoreEvent(
   [AuditScope("guild")] string GuildId,
   [AuditActor] string ActorId,
   [AuditTarget, AuditSubject] string TargetId,
   string Note);
