using System.Collections.Concurrent;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Thread-safe in-memory store tracking the latest tamper-evident <see cref="AuditChainHead"/> per scope.
/// </summary>
public sealed class InMemoryAuditHashStateStore : IAuditHashStateStore
{
   private readonly ConcurrentDictionary<AuditScopeKey, AuditChainHead> _heads = new();

   /// <inheritdoc />
   public AuditChainHead? GetHead(AuditScopeKey scope)
      => _heads.TryGetValue(scope, out var head) ? head : null;

   /// <inheritdoc />
   public void SetHead(AuditScopeKey scope, AuditChainHead head)
      => _heads[scope] = head;

   /// <summary>Clears all tracked scope chain heads from memory.</summary>
   public void Clear()
      => _heads.Clear();
}
