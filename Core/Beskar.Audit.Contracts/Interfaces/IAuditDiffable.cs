using System.Text.Json;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Source-generated contract implemented by every <c>[AuditDiff]</c> type for property-by-property diffing.
/// </summary>
public interface IAuditDiffable<TSelf>
   where TSelf : IAuditDiffable<TSelf>
{
   /// <summary>Stable machine-readable event code emitted for diffs of this type.</summary>
   public static abstract string DiffEventCode { get; }

   /// <summary>Schema version of the emitted diff payload.</summary>
   public static abstract int DiffEventVersion { get; }

   /// <summary>Logical category assigned to emitted diff records.</summary>
   public static abstract string DiffCategory { get; }

   /// <summary>Default severity assigned to emitted diff records.</summary>
   public static abstract AuditSeverity DiffSeverity { get; }

   /// <summary>Default owning scope type for emitted diff records.</summary>
   public static abstract string? DefaultScopeType { get; }

   /// <summary>Writes all changed properties between <paramref name="before"/> and <paramref name="after"/> and returns the change count.</summary>
   public static abstract int WriteDiffJson(
      Utf8JsonWriter writer,
      in TSelf before,
      in TSelf after,
      IAuditRedactor redactor,
      IAuditPersonalDataProtector? protector = null,
      string? subjectId = null);
}
