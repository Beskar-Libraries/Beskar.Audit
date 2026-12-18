namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks the member identifying the actor who performed the audited action.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditActorAttribute : Attribute;
