using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Keyset-paginated slice of audit records returned by an audit query.
/// </summary>
public sealed record AuditPage(
   IReadOnlyList<AuditRecord> Items,
   AuditCursor? NextCursor,
   bool HasMore);
