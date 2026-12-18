using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("guild.member.added", Version = 2, Category = "guild", Severity = AuditSeverity.Notice, Template = "{{Guild}} {ActorId} added {MemberId} ({MemberEmail})")]
[AuditTemplate("de", "{{Gilde}} {ActorId} hat {MemberId} ({MemberEmail}) hinzugefügt")]
public readonly partial record struct GuildMemberAddedEvent(
   [AuditScope("guild"), AuditEntity("guild")] string GuildId,
   [AuditActor, AuditEntity("user")] string ActorId,
   [AuditTarget, AuditSubject, AuditEntity("user")] string MemberId,
   [AuditPersonalData] string MemberEmail,
   [AuditRedact(AuditRedactionMode.Last4)] string InviteCode,
   [AuditHash] string ClientFingerprint,
   [AuditPropertyName("role_label")] string RoleName,
   [AuditIgnore] string EphemeralSecret = "ignored");
