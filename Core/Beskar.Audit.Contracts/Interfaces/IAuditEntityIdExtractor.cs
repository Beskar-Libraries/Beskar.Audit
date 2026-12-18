using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Extracts logical entity identifiers from an <see cref="AuditRecord"/> for page-level batch hydration.
/// </summary>
public interface IAuditEntityIdExtractor
{
   /// <summary>Logical entity type extracted by this component (for example, <c>user</c> or <c>role</c>).</summary>
   public string EntityType { get; }

   /// <summary>Adds any referenced entity identifiers from <paramref name="record"/> into <paramref name="destination"/>.</summary>
   public void CollectIds(AuditRecord record, HashSet<string> destination);
}
