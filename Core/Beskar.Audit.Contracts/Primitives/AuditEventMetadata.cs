namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Routing and ownership metadata extracted from a strongly-typed audit event without reflection.
/// </summary>
public readonly record struct AuditEventMetadata(
   string? ScopeType,
   string? ScopeId,
   string? ActorId,
   string? TargetId,
   string? SubjectId = null)
{
   /// <summary>Gets the normalized scope key derived from <see cref="ScopeType"/> and <see cref="ScopeId"/>.</summary>
   public AuditScopeKey ScopeKey => new(ScopeType, ScopeId);
}
