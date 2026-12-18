namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

/// <summary>
/// Opt-in contract for EF Core entities whose <c>Added</c>, <c>Modified</c>, and <c>Deleted</c> changes
/// are automatically audited by <see cref="BeskarAuditSaveChangesInterceptor"/> inside the same database transaction.
/// </summary>
public interface IAuditTrackedEntity
{
   /// <summary>Owning scope type (for example, <c>guild</c> or <c>tenant</c>).</summary>
   public string AuditScopeType { get; }

   /// <summary>Owning scope identifier.</summary>
   public string AuditScopeId { get; }

   /// <summary>Primary target entity identifier recorded on the audit entry.</summary>
   public string AuditTargetId { get; }

   /// <summary>Optional GDPR data subject identifier associated with personal data on this entity.</summary>
   public string? AuditSubjectId => null;

   /// <summary>Optional logical audit category override (defaults to <see cref="AuditScopeType"/>).</summary>
   public string? AuditCategory => null;
}
