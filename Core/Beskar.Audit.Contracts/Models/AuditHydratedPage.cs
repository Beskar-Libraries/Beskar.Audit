using System.Diagnostics.CodeAnalysis;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Audit page paired with side-loaded entity lookup maps resolved in a single batch per entity type.
/// </summary>
public sealed class AuditHydratedPage(
   IReadOnlyList<AuditRecord> items,
   AuditCursor? nextCursor,
   bool hasMore,
   IReadOnlyDictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>> resolved)
{
   /// <summary>Audit records belonging to this page.</summary>
   public IReadOnlyList<AuditRecord> Items { get; } = items ?? throw new ArgumentNullException(nameof(items));

   /// <summary>Opaque cursor for fetching the subsequent page, if any.</summary>
   public AuditCursor? NextCursor { get; } = nextCursor;

   /// <summary>Indicates whether additional matching records exist beyond this page.</summary>
   public bool HasMore { get; } = hasMore;

   /// <summary>Normalized lookup map keyed by <c>EntityType -&gt; (EntityId -&gt; AuditResolvedEntity)</c>.</summary>
   public IReadOnlyDictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>> Resolved { get; } =
      resolved ?? throw new ArgumentNullException(nameof(resolved));

   /// <summary>Looks up a hydrated entity card by logical type and identifier.</summary>
   public bool TryResolve(string entityType, string? id, [NotNullWhen(true)] out AuditResolvedEntity? entity)
   {
      if (!string.IsNullOrEmpty(entityType)
         && !string.IsNullOrEmpty(id)
         && Resolved.TryGetValue(entityType, out var bucket)
         && bucket is not null
         && bucket.TryGetValue(id, out entity))
      {
         return true;
      }

      entity = null;
      return false;
   }
}
