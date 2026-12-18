using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.EntityFrameworkCore.Entities;

/// <summary>
/// Per-scope transactional hash-chain head row updated atomically inside the same database transaction
/// as <see cref="AuditEntryEntity"/> to guarantee linear multi-pod hash chaining.
/// </summary>
public sealed class AuditScopeHeadEntity
{
   /// <summary>Canonical scope key primary key.</summary>
   public string ScopeKey { get; set; } = string.Empty;

   /// <summary>Optional owning scope type.</summary>
   public string? ScopeType { get; set; }

   /// <summary>Optional owning scope identifier.</summary>
   public string? ScopeId { get; set; }

   /// <summary>Latest committed sequence number in this scope's chain.</summary>
   public long LastSequence { get; set; }

   /// <summary>Latest committed SHA-256 chain digest.</summary>
   public string LastHash { get; set; } = AuditHash.Genesis.Value;

   /// <summary>UTC ticks when this chain head was last updated.</summary>
   public long UpdatedAtUtcTicks { get; set; }

   /// <summary>Optimistic concurrency token preventing concurrent multi-pod chain forks.</summary>
   public long Version { get; set; }
}
