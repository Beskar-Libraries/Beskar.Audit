using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.PostgreSql.Tests.Helpers;

public sealed class StubAuditReader(IReadOnlyList<AuditRecord> records) : IAuditReader
{
   public AuditQuery? LastQuery { get; private set; }

   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      LastQuery = query;

      var limit = query.Limit <= 0 ? records.Count : Math.Min(records.Count, query.Limit);

      for (var i = 0; i < limit; i++)
      {
         ct.ThrowIfCancellationRequested();
         yield return records[i];
      }

      await Task.CompletedTask;
   }

   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
      => ValueTask.FromResult(new AuditPage(records, null, false));

   public ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
      => ValueTask.FromResult((long)records.Count);

   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(AuditScopeKey scope, CancellationToken ct = default)
      => ValueTask.FromResult(AuditChainVerificationResult.Valid(records.Count, AuditSequenceNumber.Genesis, AuditHash.Empty));
}
