using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Lightweight reference identifying an entity extracted from an audit record for read-time batch hydration.
/// </summary>
public readonly record struct AuditEntityReference(
   string EntityType,
   string EntityId,
   AuditEntityReferenceKind Kind);
