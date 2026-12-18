namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks the member identifying the owning audit scope or partition key (for example, <c>GuildId</c> or <c>TenantId</c>).
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditScopeAttribute(string? scopeType = null) : Attribute
{
   /// <summary>Optional scope type overriding <see cref="AuditEventAttribute.ScopeType"/>.</summary>
   public string? ScopeType { get; } = scopeType;
}
