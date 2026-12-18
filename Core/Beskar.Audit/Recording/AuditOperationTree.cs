using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Recording;

/// <summary>
/// Reconstructed parent summary and chronological child audit records for a grouped operation.
/// </summary>
public sealed record AuditOperationTree(
   AuditOperationId OperationId,
   AuditRecord? Summary,
   IReadOnlyList<AuditRecord> Children);
