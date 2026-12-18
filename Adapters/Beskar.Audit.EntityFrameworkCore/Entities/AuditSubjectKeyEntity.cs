namespace Beskar.Audit.EntityFrameworkCore.Entities;

/// <summary>
/// Durable per-subject Data Encryption Key (DEK) row supporting GDPR crypto-shredding.
/// </summary>
public sealed class AuditSubjectKeyEntity
{
   /// <summary>Unique GDPR data subject identifier.</summary>
   public string SubjectId { get; set; } = string.Empty;

   /// <summary>Raw or KEK-wrapped 32-byte key material, cleared to <c>null</c> upon shredding.</summary>
   public byte[]? KeyBytes { get; set; }

   /// <summary>UTC ticks when the key was created.</summary>
   public long CreatedAtUtcTicks { get; set; }

   /// <summary>UTC ticks when the key was shredded, or <c>null</c> while active.</summary>
   public long? ShreddedAtUtcTicks { get; set; }
}
