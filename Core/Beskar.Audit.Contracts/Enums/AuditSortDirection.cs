using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Chronological sort direction for audit log queries.
/// </summary>
[FastEnum]
public enum AuditSortDirection : byte
{
   /// <summary>Newest audit records first.</summary>
   Descending = 0,

   /// <summary>Oldest audit records first.</summary>
   Ascending = 1
}
