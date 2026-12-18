using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Governance;

/// <summary>
/// Extension members composing governance decorators over <see cref="IAuditReader"/>.
/// </summary>
public static class AuditReaderGovernanceExtensions
{
   extension(IAuditReader reader)
   {
      /// <summary>Creates a scope-locked view restricted to <paramref name="scope"/>.</summary>
      public ScopedAuditReader ForScope(AuditScopeKey scope)
         => new(reader, scope);

      /// <summary>Creates a scope-locked view restricted to <paramref name="scopeType"/> and <paramref name="scopeId"/>.</summary>
      public ScopedAuditReader ForScope(string? scopeType, string scopeId)
         => new(reader, scopeType, scopeId);

      /// <summary>Wraps the reader with meta-audit read tracking via <paramref name="recorder"/>.</summary>
      public AuditingAuditReader WithReadAuditing(
         IAuditRecorder recorder,
         Func<string?>? actorResolver = null)
         => new(reader, recorder, actorResolver);
   }
}
