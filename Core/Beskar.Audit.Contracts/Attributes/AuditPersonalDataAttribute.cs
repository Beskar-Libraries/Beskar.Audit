namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks a property as GDPR personal data protected by per-subject envelope encryption for crypto-shredding.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditPersonalDataAttribute : Attribute;
