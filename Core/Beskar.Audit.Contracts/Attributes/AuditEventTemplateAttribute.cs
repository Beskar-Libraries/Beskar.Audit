namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Registers a compile-time localized message template for an audit event at the assembly level.
/// </summary>
[AttributeUsage(AttributeTargets.Assembly, AllowMultiple = true)]
public sealed class AuditEventTemplateAttribute(Type eventType, string language, string template) : Attribute
{
   /// <summary>Target <see cref="AuditEventAttribute"/> type.</summary>
   public Type EventType { get; } = eventType;

   /// <summary>BCP-47 language tag for the template.</summary>
   public string Language { get; } = language;

   /// <summary>Localized message template containing compile-time validated property placeholders.</summary>
   public string Template { get; } = template;
}
