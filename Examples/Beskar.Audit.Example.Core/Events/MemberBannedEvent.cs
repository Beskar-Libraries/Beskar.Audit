using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Core.Events;

[AuditEvent(
   "guild.member.banned",
   Category = "moderation",
   Severity = AuditSeverity.Warning,
   Template = "{ActorId} banned {MemberId} ({MemberEmail}) for '{Reason}'")]
[AuditTemplate("de", "{ActorId} hat {MemberId} ({MemberEmail}) wegen '{Reason}' gebannt")]
[AuditTemplate("ja", "{ActorId} が {MemberId} ({MemberEmail}) を「{Reason}」でBANしました")]
public readonly partial record struct MemberBannedEvent(
   [property: AuditScope("guild")] string GuildId,
   [property: AuditActor, AuditEntity("user")] string ActorId,
   [property: AuditTarget, AuditSubject, AuditEntity("user")] string MemberId,
   [property: AuditPersonalData] string MemberEmail,
   [property: AuditRedact(AuditRedactionMode.Last4)] string InviteCode,
   string Reason);
