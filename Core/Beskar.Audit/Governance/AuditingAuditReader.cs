using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Governance;

/// <summary>
/// Compliance decorator (SOC 2 / HIPAA / ISO 27001) that records a meta-audit event (<c>audit.log.queried</c>)
/// whenever audit logs are queried, with recursion suppression.
/// </summary>
public sealed class AuditingAuditReader(
   IAuditReader inner,
   IAuditRecorder recorder,
   Func<string?>? actorResolver = null) : IAuditReader
{
   private const string QueriedEventCode = "audit.log.queried";

   private static readonly AsyncLocal<bool> Suppress = new();

   private readonly IAuditReader _inner = inner ?? throw new ArgumentNullException(nameof(inner));
   private readonly IAuditRecorder _recorder = recorder ?? throw new ArgumentNullException(nameof(recorder));
   private readonly Func<string?>? _actorResolver = actorResolver;

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      await RecordReadAccessAsync(query, ct).ConfigureAwait(false);

      await foreach (var record in _inner.QueryAsync(query, ct).ConfigureAwait(false))
      {
         yield return record;
      }
   }

   /// <inheritdoc />
   public async ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      await RecordReadAccessAsync(query, ct).ConfigureAwait(false);
      return await _inner.QueryPageAsync(query, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      await RecordReadAccessAsync(query, ct).ConfigureAwait(false);
      return await _inner.CountAsync(query, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(AuditScopeKey scope, CancellationToken ct = default)
      => _inner.VerifyChainAsync(scope, ct);

   private async ValueTask RecordReadAccessAsync(AuditQuery query, CancellationToken ct)
   {
      if (Suppress.Value)
      {
         return;
      }

      Suppress.Value = true;

      try
      {
         var scopeId = $"{query.ScopeType ?? "global"}:{query.ScopeId ?? "_all"}";

         await _recorder.RecordRawAsync(
            eventCode: QueriedEventCode,
            scopeType: "audit_access",
            scopeId: scopeId,
            actorId: _actorResolver?.Invoke(),
            fields: (ref AuditExtraFieldsWriter writer) =>
            {
               writer.Add("filterScopeType", query.ScopeType);
               writer.Add("filterScopeId", query.ScopeId);
               writer.Add("filterActorId", query.ActorId);
               writer.Add("filterTargetId", query.TargetId);
               writer.Add("filterSubjectId", query.SubjectId);
               writer.Add("filterCategory", query.Category);
               writer.Add("hasSearchText", !string.IsNullOrEmpty(query.SearchText));
               writer.Add("limit", query.Limit);

               if (query.FromUtc.HasValue)
               {
                  writer.Add("filterFromUtc", query.FromUtc.Value);
               }

               if (query.ToUtc.HasValue)
               {
                  writer.Add("filterToUtc", query.ToUtc.Value);
               }

               if (query.EventCodes is { Count: > 0 })
               {
                  writer.Add("filterEventCodeCount", query.EventCodes.Count);
               }
            },
            severity: AuditSeverity.Notice,
            category: "audit",
            ct: ct).ConfigureAwait(false);
      }
      finally
      {
         Suppress.Value = false;
      }
   }
}
