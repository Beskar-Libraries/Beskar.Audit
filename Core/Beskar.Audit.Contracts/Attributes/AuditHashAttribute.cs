namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Replaces a property value with a deterministic salted cryptographic hash digest at compile time.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditHashAttribute : Attribute;
