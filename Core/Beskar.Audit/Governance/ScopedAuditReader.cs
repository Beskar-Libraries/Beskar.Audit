using System.Runtime.CompilerServices;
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

      if (Scope.ScopeType is not null)
      {
         return _inner.QueryAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
      }

      return QueryUntypedScopeAsync(query, ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      if (Scope.ScopeType is not null)
      {
         return _inner.QueryPageAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
      }

      return AuditReaderPaging.QueryPageCoreAsync(this, query, ct);
   }

   /// <inheritdoc />
   public ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      if (Scope.ScopeType is not null)
      {
         return _inner.CountAsync(query.CloneWithScope(Scope.ScopeType, Scope.ScopeId!), ct);
      }

      return CountUntypedScopeAsync(query, ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(AuditScopeKey scope, CancellationToken ct = default)
      => _inner.VerifyChainAsync(Scope, ct);

   private async IAsyncEnumerable<AuditRecord> QueryUntypedScopeAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct)
   {
      var scopedQuery = new AuditQuery
      {
         ScopeType = null,
         ScopeId = Scope.ScopeId!,
         ActorId = query.ActorId,
         TargetId = query.TargetId,
         SubjectId = query.SubjectId,
         Category = query.Category,
         OperationId = query.OperationId,
         EventCodes = query.EventCodes,
         MinSeverity = query.MinSeverity,
         FromUtc = query.FromUtc,
         ToUtc = query.ToUtc,
         SearchText = query.SearchText,
         SortDirection = query.SortDirection,
         Cursor = query.Cursor,
         Offset = 0,
         Limit = 0
      };

      var skip = query.Cursor.HasValue ? 0 : Math.Max(0, query.Offset);
      var limit = query.Limit;
      var matchedIndex = 0;
      var yielded = 0;

      await foreach (var record in _inner.QueryAsync(scopedQuery, ct).ConfigureAwait(false))
      {
         if (!record.ScopeKey.Equals(Scope))
         {
            continue;
         }

         if (matchedIndex++ < skip)
         {
            continue;
         }

         yield return record;
         yielded++;

         if (limit > 0 && yielded >= limit)
         {
            yield break;
         }
      }
   }

   private async ValueTask<long> CountUntypedScopeAsync(AuditQuery query, CancellationToken ct)
   {
      var scopedQuery = new AuditQuery
      {
         ScopeType = null,
         ScopeId = Scope.ScopeId!,
         ActorId = query.ActorId,
         TargetId = query.TargetId,
         SubjectId = query.SubjectId,
         Category = query.Category,
         OperationId = query.OperationId,
         EventCodes = query.EventCodes,
         MinSeverity = query.MinSeverity,
         FromUtc = query.FromUtc,
         ToUtc = query.ToUtc,
         SearchText = query.SearchText,
         SortDirection = query.SortDirection,
         Cursor = query.Cursor,
         Offset = 0,
         Limit = 0
      };

      long total = 0;

      await foreach (var record in _inner.QueryAsync(scopedQuery, ct).ConfigureAwait(false))
      {
         if (record.ScopeKey.Equals(Scope))
         {
            total++;
         }
      }

      return total;
   }
}
