using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Redacts a property at compile time before writing it to the audit payload or diff.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditRedactAttribute(AuditRedactionMode mode = AuditRedactionMode.Full) : Attribute
{
   /// <summary>Redaction strategy applied to the property value.</summary>
   public AuditRedactionMode Mode { get; } = mode;

   /// <summary>Replacement mask string used when redacting the value.</summary>
   public string Mask { get; set; } = "***";
}
