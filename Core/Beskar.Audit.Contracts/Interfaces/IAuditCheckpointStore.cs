using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Persists and queries cryptographically signed hash-chain checkpoints for audit scopes.
/// </summary>
public interface IAuditCheckpointStore
{
   /// <summary>Persists a signed checkpoint anchoring a scope's hash chain.</summary>
   public ValueTask SaveCheckpointAsync(AuditCheckpoint checkpoint, CancellationToken ct = default);

   /// <summary>Retrieves the most recent checkpoint recorded for <paramref name="scope"/>, if any.</summary>
   public ValueTask<AuditCheckpoint?> GetLatestCheckpointAsync(AuditScopeKey scope, CancellationToken ct = default);

   /// <summary>Streams all checkpoints recorded for <paramref name="scope"/> in sequence order.</summary>
   public IAsyncEnumerable<AuditCheckpoint> GetCheckpointsAsync(AuditScopeKey scope, CancellationToken ct = default);
}
