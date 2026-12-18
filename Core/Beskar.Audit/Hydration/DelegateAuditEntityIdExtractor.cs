using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Delegate-backed <see cref="IAuditEntityIdExtractor"/> collecting entity identifiers from an <see cref="AuditRecord"/>.
/// </summary>
public sealed class DelegateAuditEntityIdExtractor : IAuditEntityIdExtractor
{
   private readonly Action<AuditRecord, HashSet<string>> _collect;

   /// <inheritdoc />
   public string EntityType { get; }

   /// <summary>Creates a delegate-backed extractor for <paramref name="entityType"/>.</summary>
   public DelegateAuditEntityIdExtractor(
      string entityType,
      Action<AuditRecord, HashSet<string>> collect)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(entityType);
      ArgumentNullException.ThrowIfNull(collect);

      EntityType = entityType;
      _collect = collect;
   }

   /// <inheritdoc />
   public void CollectIds(AuditRecord record, HashSet<string> destination)
   {
      ArgumentNullException.ThrowIfNull(record);
      ArgumentNullException.ThrowIfNull(destination);

      _collect(record, destination);
   }
}
