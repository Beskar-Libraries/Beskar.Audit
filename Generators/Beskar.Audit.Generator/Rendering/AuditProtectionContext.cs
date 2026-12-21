using Beskar.Audit.Generator.Models;

namespace Beskar.Audit.Generator.Rendering;

internal readonly record struct AuditProtectionContext(
   bool IsPersonalData,
   bool IsRedacted,
   byte RedactMode,
   string RedactMask,
   bool IsHashed,
   string AadName)
{
   public static AuditProtectionContext None { get; } = new(false, false, 0, "***", false, string.Empty);

   public bool HasProtection => IsPersonalData || IsRedacted || IsHashed;

   public static AuditProtectionContext FromProperty(AuditPropertySpec property)
      => new(
         property.IsPersonalData,
         property.IsRedacted,
         property.RedactMode,
         property.RedactMask,
         property.IsHashed,
         property.JsonName);
}
