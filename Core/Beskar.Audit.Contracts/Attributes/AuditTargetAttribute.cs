namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks the member identifying the primary target entity affected by the audited action.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditTargetAttribute : Attribute;
