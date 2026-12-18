using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TrackedGuildEntity : IAuditTrackedEntity
{
   public Guid Id { get; set; }

   public string GuildId { get; set; } = string.Empty;

   [AuditPropertyName("displayTitle")]
   public string Title { get; set; } = string.Empty;

   [AuditIgnore]
   public string InternalScratch { get; set; } = string.Empty;

   [AuditRedact(AuditRedactionMode.Email)]
   public string ContactEmail { get; set; } = string.Empty;

   [AuditHash]
   public string ApiSecret { get; set; } = string.Empty;

   [AuditPersonalData]
   public string OwnerFullName { get; set; } = string.Empty;

   public bool IsVerified { get; set; }

   public int MemberCount { get; set; }

   public long StorageBytes { get; set; }

   public short Tier { get; set; }

   public byte Flags { get; set; }

   public double Score { get; set; }

   public float Weight { get; set; }

   public decimal Balance { get; set; }

   public DateTime CreatedUtc { get; set; }

   public DateTimeOffset UpdatedUtc { get; set; }

   public string AuditScopeType => "guild";

   public string AuditScopeId => GuildId;

   public string AuditTargetId => Id.ToString("D");

   public string? AuditSubjectId => "subject-" + GuildId;

   public string? AuditCategory => "guilds";
}
