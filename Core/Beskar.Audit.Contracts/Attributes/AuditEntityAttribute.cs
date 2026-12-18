namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Tags an audit event member with a logical entity type for compile-time read hydration batching.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditEntityAttribute(string entityType) : Attribute
{
   /// <summary>Logical entity type identifier (for example, <c>user</c>, <c>role</c>, or <c>guild</c>).</summary>
   public string EntityType { get; } = entityType;
}
