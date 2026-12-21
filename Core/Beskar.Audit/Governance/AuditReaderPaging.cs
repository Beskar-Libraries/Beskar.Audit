using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Governance;

/// <summary>
/// Shared keyset pagination helper for <see cref="IAuditReader"/> implementations.
/// </summary>
public static class AuditReaderPaging
{
   /// <summary>
   /// Executes a keyset-paginated query by probing <c>limit + 1</c> records and encoding an opaque <see cref="AuditCursor"/> when more exist.
   /// </summary>
   public static async ValueTask<AuditPage> QueryPageCoreAsync(
      IAuditReader reader,
      AuditQuery query,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(reader);
      ArgumentNullException.ThrowIfNull(query);

      var requested = query.Limit <= 0 ? 50 : query.Limit;
      var probeLimit = requested == int.MaxValue ? int.MaxValue : requested + 1;

      var probeQuery = new AuditQuery
      {
         ScopeType = query.ScopeType,
         ScopeId = query.ScopeId,
         ActorId = query.ActorId,
         TargetId = query.TargetId,
         SubjectId = query.SubjectId,
         Category = query.Category,
         EventCodes = query.EventCodes,
         MinSeverity = query.MinSeverity,
         FromUtc = query.FromUtc,
         ToUtc = query.ToUtc,
         OperationId = query.OperationId,
         SearchText = query.SearchText,
         SortDirection = query.SortDirection,
         Offset = query.Cursor.HasValue ? 0 : Math.Max(0, query.Offset),
         Cursor = query.Cursor,
         Limit = probeLimit
      };

      var items = new List<AuditRecord>(Math.Min(requested, 1024));
      var hasMore = false;

      await foreach (var record in reader.QueryAsync(probeQuery, ct).ConfigureAwait(false))
      {
         if (items.Count < requested)
         {
            items.Add(record);
         }
         else
         {
            hasMore = true;
            break;
         }
      }

      AuditCursor? nextCursor = hasMore && items.Count > 0
         ? AuditCursor.From(items[^1].OccurredAtUtc, items[^1].Id)
         : null;

      return new AuditPage(items, nextCursor, hasMore);
   }
}
