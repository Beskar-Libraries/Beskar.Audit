using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Benchmarks.Models;

[AuditEvent(
   "guild.member.banned",
   Category = "moderation",
   Severity = AuditSeverity.Warning,
   Template = "{ActorId} banned {MemberId} ({Reason})")]
[AuditTemplate("de", "{ActorId} hat {MemberId} gebannt ({Reason})")]
[AuditTemplate("fr", "{ActorId} a banni {MemberId} ({Reason})")]
public readonly partial record struct BenchmarkMemberBannedEvent(
   [property: AuditScope("guild")] string GuildId,
   [property: AuditActor] string ActorId,
   [property: AuditTarget] string MemberId,
   [property: AuditSubject] string SubjectId,
   [property: AuditPersonalData] string MemberEmail,
   [property: AuditRedact] string InternalToken,
   [property: AuditHash] string IpHash,
   string Reason,
   int DurationDays);
