namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Explicitly acknowledges that a property matching a PII or secret naming heuristic is safe to store in plaintext.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AuditAllowPlaintextAttribute(string? reason = null) : Attribute
{
   /// <summary>Optional justification recorded for reviewers and compliance audits.</summary>
   public string? Reason { get; } = reason;
}
