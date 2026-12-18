namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Excludes a property from source-generated audit serialization, diffing, and PII diagnostics.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditIgnoreAttribute : Attribute;
