namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Declares the BCP-47 languages supported by an assembly for compile-time translation completeness checks.
/// </summary>
[AttributeUsage(AttributeTargets.Assembly, AllowMultiple = false)]
public sealed class AuditSupportedLanguagesAttribute(params string[] languages) : Attribute
{
   /// <summary>Supported BCP-47 language tags validated against every audit event in the assembly.</summary>
   public string[] Languages { get; } = languages;

   /// <summary>Fallback BCP-47 language tag when no explicit language matches.</summary>
   public string DefaultLanguage { get; set; } = "en";

   /// <summary>When <c>true</c>, missing translations emit compiler errors instead of warnings.</summary>
   public bool Strict { get; set; }
}
