namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Overrides the serialized JSON property name emitted by the source generator for schema stability.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditPropertyNameAttribute(string name) : Attribute
{
   /// <summary>Explicit JSON property name used during serialization and deserialization.</summary>
   public string Name { get; } = name;
}
