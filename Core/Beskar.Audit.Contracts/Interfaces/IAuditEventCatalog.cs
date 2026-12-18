using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Polymorphic contract for source-generated audit event catalogs supporting zero-reflection localized formatting.
/// </summary>
public interface IAuditEventCatalog
{
   /// <summary>All compile-time audit event descriptors discovered in the assembly.</summary>
   public IReadOnlyList<AuditEventDescriptor> Events { get; }

   /// <summary>Normalized BCP-47 languages declared as supported by the assembly.</summary>
   public IReadOnlyList<string> SupportedLanguages { get; }

   /// <summary>Default fallback BCP-47 language tag.</summary>
   public string DefaultLanguage { get; }

   /// <summary>Attempts to retrieve the descriptor matching <paramref name="eventCode"/>.</summary>
   public bool TryGetDescriptor(string eventCode, out AuditEventDescriptor? descriptor);

   /// <summary>Formats a persisted audit record in <paramref name="language"/> without reflection.</summary>
   public string? FormatRecord(
      AuditRecord record,
      string? language = null,
      IAuditRedactor? redactor = null,
      IAuditPersonalDataProtector? protector = null,
      IAuditUpcasterPipeline? upcasters = null);

   /// <summary>Computes translation completeness coverage for <paramref name="language"/>.</summary>
   public AuditTranslationCoverage GetTranslationCoverage(string language);
}
