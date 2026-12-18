namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Declares a compile-time localized message template on an <see cref="AuditEventAttribute"/> type or partial declaration.
/// </summary>
[AttributeUsage(AttributeTargets.Struct | AttributeTargets.Class, AllowMultiple = true, Inherited = false)]
public sealed class AuditTemplateAttribute(string language, string template) : Attribute
{
   /// <summary>BCP-47 language tag (for example, <c>en</c>, <c>de</c>, or <c>de-AT</c>).</summary>
   public string Language { get; } = language;

   /// <summary>Localized message template containing compile-time validated property placeholders.</summary>
   public string Template { get; } = template;
}
