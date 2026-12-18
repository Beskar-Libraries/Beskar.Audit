namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks the member identifying the GDPR data subject whose encryption key protects <see cref="AuditPersonalDataAttribute"/> fields.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditSubjectAttribute : Attribute;
