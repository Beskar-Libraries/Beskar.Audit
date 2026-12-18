using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Filter, sort, and pagination specification for querying persisted audit records.
/// </summary>
public sealed class AuditQuery
{
   /// <summary>Optional owning scope type filter.</summary>
   public string? ScopeType { get; set; }

   /// <summary>Optional owning scope identifier filter.</summary>
   public string? ScopeId { get; set; }

   /// <summary>Optional actor identifier filter.</summary>
   public string? ActorId { get; set; }

   /// <summary>Optional target entity identifier filter.</summary>
   public string? TargetId { get; set; }

   /// <summary>Optional GDPR data subject identifier filter.</summary>
   public string? SubjectId { get; set; }

   /// <summary>Optional logical category filter.</summary>
   public string? Category { get; set; }

   /// <summary>Optional whitelist of event codes to include.</summary>
   public IReadOnlyList<string>? EventCodes { get; set; }

   /// <summary>Optional minimum severity threshold.</summary>
   public AuditSeverity? MinSeverity { get; set; }

   /// <summary>Optional inclusive lower UTC timestamp bound.</summary>
   public DateTimeOffset? FromUtc { get; set; }

   /// <summary>Optional inclusive upper UTC timestamp bound.</summary>
   public DateTimeOffset? ToUtc { get; set; }

   /// <summary>Optional grouped operation identifier filter.</summary>
   public AuditOperationId? OperationId { get; set; }

   /// <summary>Optional free-text search filter across messages and payloads.</summary>
   public string? SearchText { get; set; }

   /// <summary>Chronological sort direction (defaults to <see cref="AuditSortDirection.Descending"/>).</summary>
   public AuditSortDirection SortDirection { get; set; } = AuditSortDirection.Descending;

   /// <summary>Optional row offset used when <see cref="Cursor"/> is not supplied.</summary>
   public int Offset { get; set; }

   /// <summary>Maximum number of audit records to return (defaults to <c>50</c>).</summary>
   public int Limit { get; set; } = 50;

   /// <summary>Optional opaque keyset pagination cursor from a previous <see cref="AuditPage"/>.</summary>
   public AuditCursor? Cursor { get; set; }

   /// <summary>Returns a copy of this query strictly bound to the specified scope.</summary>
   public AuditQuery CloneWithScope(string? scopeType, string scopeId)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(scopeId);

      return new()
      {
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = ActorId,
         TargetId = TargetId,
         SubjectId = SubjectId,
         Category = Category,
         EventCodes = EventCodes is null ? null : [.. EventCodes],
         MinSeverity = MinSeverity,
         FromUtc = FromUtc,
         ToUtc = ToUtc,
         OperationId = OperationId,
         SearchText = SearchText,
         SortDirection = SortDirection,
         Offset = Offset,
         Limit = Limit,
         Cursor = Cursor
      };
   }
}
