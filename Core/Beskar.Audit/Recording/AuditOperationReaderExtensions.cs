using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Recording;

/// <summary>
/// Extension members reconstructing grouped <see cref="AuditOperationTree"/> hierarchies from an <see cref="IAuditReader"/>.
/// </summary>
public static class AuditOperationReaderExtensions
{
   private static ReadOnlySpan<byte> OperationIdJsonPropertyUtf8 => "\"operationId\":"u8;

   extension(IAuditReader reader)
   {
      /// <summary>
      /// Reconstructs the parent summary and chronological child records for <paramref name="operationId"/>.
      /// </summary>
      public async ValueTask<AuditOperationTree> GetOperationTreeAsync(
         AuditOperationId operationId,
         AuditScopeKey? scope = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(reader);

         if (operationId.IsEmpty)
         {
            throw new ArgumentException("OperationId must not be empty.", nameof(operationId));
         }

         AuditRecord? summary = null;
         var children = new List<AuditRecord>();
         var correlationText = operationId.Value.ToString("N");

         var query = new AuditQuery
         {
            ScopeType = scope?.ScopeType,
            ScopeId = scope?.ScopeId,
            OperationId = operationId,
            SortDirection = AuditSortDirection.Ascending,
            Limit = 0
         };

         await foreach (var record in reader.QueryAsync(query, ct).ConfigureAwait(false))
         {
            if (scope.HasValue && !record.ScopeKey.Equals(scope.Value))
            {
               continue;
            }

            var matchesOperation = record.OperationId == operationId
               || string.Equals(record.CorrelationId, correlationText, StringComparison.Ordinal);

            if (!matchesOperation)
            {
               continue;
            }

            if (IsOperationSummaryRecord(record))
            {
               summary = record;
            }
            else
            {
               children.Add(record);
            }
         }

         return new AuditOperationTree(operationId, summary, children);
      }
   }

   private static bool IsOperationSummaryRecord(AuditRecord record)
   {
      var hasSummarySuffix = record.EventCode.EndsWith(".completed", StringComparison.Ordinal)
         || record.EventCode.EndsWith(".failed", StringComparison.Ordinal)
         || record.EventCode.EndsWith(".cancelled", StringComparison.Ordinal);

      return hasSummarySuffix
         && record.PayloadUtf8.Span.IndexOf(OperationIdJsonPropertyUtf8) >= 0;
   }
}
