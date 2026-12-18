using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Internal;

internal static class AuditQueryMatcher
{
   public static bool Matches(AuditRecord record, AuditQuery query)
   {
      if (!string.IsNullOrEmpty(query.ScopeType)
         && !string.Equals(record.ScopeType, query.ScopeType, StringComparison.OrdinalIgnoreCase))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(query.ScopeId)
         && !string.Equals(record.ScopeId, query.ScopeId, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(query.ActorId)
         && !string.Equals(record.ActorId, query.ActorId, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(query.TargetId)
         && !string.Equals(record.TargetId, query.TargetId, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(query.SubjectId)
         && !string.Equals(record.SubjectId, query.SubjectId, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(query.Category)
         && !string.Equals(record.Category, query.Category, StringComparison.OrdinalIgnoreCase))
      {
         return false;
      }

      if (query.OperationId.HasValue
         && record.OperationId != query.OperationId.Value
         && !string.Equals(record.CorrelationId, query.OperationId.Value.Value.ToString("N", CultureInfo.InvariantCulture), StringComparison.Ordinal))
      {
         return false;
      }

      if (query.MinSeverity.HasValue && record.Severity < query.MinSeverity.Value)
      {
         return false;
      }

      if (query.FromUtc.HasValue && record.OccurredAtUtc < query.FromUtc.Value)
      {
         return false;
      }

      if (query.ToUtc.HasValue && record.OccurredAtUtc > query.ToUtc.Value)
      {
         return false;
      }

      if (query.Cursor.HasValue)
      {
         var cursor = query.Cursor.Value;
         var ticks = record.OccurredAtUtc.UtcTicks;

         if (query.SortDirection == AuditSortDirection.Ascending)
         {
            if (ticks < cursor.OccurredAtUtcTicks
               || (ticks == cursor.OccurredAtUtcTicks && record.Id.CompareTo(cursor.RecordId) <= 0))
            {
               return false;
            }
         }
         else
         {
            if (ticks > cursor.OccurredAtUtcTicks
               || (ticks == cursor.OccurredAtUtcTicks && record.Id.CompareTo(cursor.RecordId) >= 0))
            {
               return false;
            }
         }
      }

      if (query.EventCodes is { Count: > 0 })
      {
         var matchedCode = false;

         for (var i = 0; i < query.EventCodes.Count; i++)
         {
            if (string.Equals(record.EventCode, query.EventCodes[i], StringComparison.Ordinal))
            {
               matchedCode = true;
               break;
            }
         }

         if (!matchedCode)
         {
            return false;
         }
      }

      if (!string.IsNullOrWhiteSpace(query.SearchText))
      {
         var term = query.SearchText;
         var matchedSearch = (record.Message is not null && record.Message.Contains(term, StringComparison.OrdinalIgnoreCase))
            || record.EventCode.Contains(term, StringComparison.OrdinalIgnoreCase)
            || record.PayloadJson.Contains(term, StringComparison.OrdinalIgnoreCase)
            || (record.ExtraJson is not null && record.ExtraJson.Contains(term, StringComparison.OrdinalIgnoreCase));

         if (!matchedSearch)
         {
            return false;
         }
      }

      return true;
   }

   public static int CompareAscending(AuditRecord left, AuditRecord right)
   {
      var tickComparison = left.OccurredAtUtc.UtcTicks.CompareTo(right.OccurredAtUtc.UtcTicks);
      return tickComparison != 0 ? tickComparison : left.Id.CompareTo(right.Id);
   }

   public static int CompareDescending(AuditRecord left, AuditRecord right)
      => CompareAscending(right, left);
}
