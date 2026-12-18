using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Routing;

/// <summary>
/// Composable, zero-reflection routing predicates for <see cref="FilteredAuditSink"/>.
/// </summary>
public static class AuditFilters
{
   /// <summary>Matches records whose severity is greater than or equal to <paramref name="minSeverity"/>.</summary>
   public static Func<AuditRecord, bool> MinSeverity(AuditSeverity minSeverity)
      => record => record.Severity >= minSeverity;

   /// <summary>Matches records belonging to <paramref name="category"/> (case-insensitive).</summary>
   public static Func<AuditRecord, bool> Category(string category)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(category);

      return record => string.Equals(record.Category, category, StringComparison.OrdinalIgnoreCase);
   }

   /// <summary>Matches records whose <see cref="AuditRecord.ScopeType"/> equals <paramref name="scopeType"/> (case-insensitive).</summary>
   public static Func<AuditRecord, bool> ScopeType(string scopeType)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(scopeType);

      return record => string.Equals(record.ScopeType, scopeType, StringComparison.OrdinalIgnoreCase);
   }

   /// <summary>Matches records belonging to a specific <paramref name="scope"/>.</summary>
   public static Func<AuditRecord, bool> Scope(AuditScopeKey scope)
      => record => record.ScopeKey.Equals(scope);

   /// <summary>Matches records whose <see cref="AuditRecord.EventCode"/> equals <paramref name="eventCode"/>.</summary>
   public static Func<AuditRecord, bool> EventCode(string eventCode)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(eventCode);

      return record => string.Equals(record.EventCode, eventCode, StringComparison.Ordinal);
   }

   /// <summary>Matches records whose <see cref="AuditRecord.EventCode"/> starts with <paramref name="prefix"/>.</summary>
   public static Func<AuditRecord, bool> EventCodePrefix(string prefix)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(prefix);

      return record => record.EventCode.StartsWith(prefix, StringComparison.Ordinal);
   }

   /// <summary>Negates <paramref name="predicate"/>.</summary>
   public static Func<AuditRecord, bool> Not(Func<AuditRecord, bool> predicate)
   {
      ArgumentNullException.ThrowIfNull(predicate);

      return record => !predicate(record);
   }

   /// <summary>Matches records satisfying all provided <paramref name="predicates"/>.</summary>
   public static Func<AuditRecord, bool> And(params Func<AuditRecord, bool>[] predicates)
   {
      ArgumentNullException.ThrowIfNull(predicates);

      return record =>
      {
         for (var i = 0; i < predicates.Length; i++)
         {
            if (!predicates[i](record))
            {
               return false;
            }
         }

         return true;
      };
   }

   /// <summary>Matches records satisfying at least one of <paramref name="predicates"/>.</summary>
   public static Func<AuditRecord, bool> Or(params Func<AuditRecord, bool>[] predicates)
   {
      ArgumentNullException.ThrowIfNull(predicates);

      return record =>
      {
         for (var i = 0; i < predicates.Length; i++)
         {
            if (predicates[i](record))
            {
               return true;
            }
         }

         return false;
      };
   }
}
