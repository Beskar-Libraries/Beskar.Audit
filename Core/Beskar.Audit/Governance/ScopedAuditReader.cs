using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Governance;

/// <summary>
/// Scope-locked <see cref="IAuditReader"/> wrapper preventing accidental cross-tenant or cross-scope audit reads.
/// </summary>
public sealed class ScopedAuditReader : IAuditReader
{
   private readonly IAuditReader _inner;

   /// <summary>Locked owning scope key enforced on every query and chain verification.</summary>
   public AuditScopeKey Scope { get; }

   /// <summary>Creates a scope-locked reader bound unconditionally to <paramref name="scope"/>.</summary>
   public ScopedAuditReader(IAuditReader inner, AuditScopeKey scope)
   {
      _inner = inner ?? throw new ArgumentNullException(nameof(inner));

      if (scope.IsGlobal)
      {
         throw new ArgumentException("ScopedAuditReader requires a non-empty ScopeId.", nameof(scope));
      }

      Scope = scope;
   }

   /// <summary>Creates a scope-locked reader bound unconditionally to <paramref name="scopeType"/> and <paramref name="scopeId"/>.</summary>
   public ScopedAuditReader(IAuditReader inner, string? scopeType, string scopeId)
      : this(inner, new AuditScopeKey(scopeType, scopeId))
   {
   }

   /// <inheritdoc />
   public IAsyncEnumerable<AuditRecord> QueryAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      return _inner.QueryAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      return _inner.QueryPageAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
   }

   /// <inheritdoc />
   public ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      return _inner.CountAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(AuditScopeKey scope, CancellationToken ct = default)
      => _inner.VerifyChainAsync(Scope, ct);
}
