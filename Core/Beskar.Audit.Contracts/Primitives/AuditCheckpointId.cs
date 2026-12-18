using Beskar.Memory.Code.TypeIdGenerator.Attributes;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed unique identifier for a cryptographically signed audit chain checkpoint.
/// </summary>
[TypeSafeId]
public readonly partial record struct AuditCheckpointId(Guid Value)
{
   /// <summary>Gets whether this identifier equals <see cref="Guid.Empty"/>.</summary>
   public bool IsEmpty => Value == Guid.Empty;

   /// <summary>Gets whether this identifier holds a non-empty value.</summary>
   public bool HasValue => Value != Guid.Empty;

   /// <summary>Creates a new time-ordered UUIDv7 checkpoint identifier.</summary>
   public static AuditCheckpointId NewId()
      => new(Guid.CreateVersion7());

   /// <summary>Creates a new time-ordered UUIDv7 checkpoint identifier anchored at <paramref name="timestamp"/>.</summary>
   public static AuditCheckpointId NewId(DateTimeOffset timestamp)
      => new(Guid.CreateVersion7(timestamp));
}
