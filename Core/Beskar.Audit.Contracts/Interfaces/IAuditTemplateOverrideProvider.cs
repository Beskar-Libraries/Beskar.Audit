namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Provides optional runtime message template overrides (for example, per-tenant CMS wording) over compile-time templates.
/// </summary>
public interface IAuditTemplateOverrideProvider
{
   /// <summary>Attempts to resolve a custom template for <paramref name="eventCode"/> and <paramref name="normalizedLanguage"/>.</summary>
   public string? TryGetTemplate(string eventCode, string normalizedLanguage);
}
