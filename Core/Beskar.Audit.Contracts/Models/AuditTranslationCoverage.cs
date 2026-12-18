namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Compile-time translation completeness report for a language across all audit events in an assembly.
/// </summary>
public sealed record AuditTranslationCoverage(
   string Language,
   int TranslatedEvents,
   int TotalEvents,
   IReadOnlyList<string> MissingEventCodes)
{
   /// <summary>Percentage of audit events translated for <see cref="Language"/>.</summary>
   public double CoveragePercent
      => TotalEvents == 0 ? 100.0 : Math.Round(100.0 * TranslatedEvents / TotalEvents, 2);

   /// <summary>Gets whether every audit event has a translation for <see cref="Language"/>.</summary>
   public bool IsComplete => MissingEventCodes.Count == 0;
}
