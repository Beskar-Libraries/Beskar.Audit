using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Read, pagination, counting, and tamper-evident chain verification contract for audit stores.
/// </summary>
public interface IAuditReader
{
   /// <summary>Streams audit records matching <paramref name="query"/>.</summary>
   public IAsyncEnumerable<AuditRecord> QueryAsync(AuditQuery query, CancellationToken ct = default);

   /// <summary>Returns a keyset-paginated slice of audit records matching <paramref name="query"/>.</summary>
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default);

   /// <summary>Counts total audit records matching <paramref name="query"/>.</summary>
   public ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default);

   /// <summary>Verifies cryptographic hash-chain integrity across all persisted records in <paramref name="scope"/>.</summary>
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      CancellationToken ct = default);
}
