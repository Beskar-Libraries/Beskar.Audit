using Beskar.Memory.Code.TypeIdGenerator.Attributes;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed unique identifier for a persisted audit record.
/// </summary>
[TypeSafeId]
public readonly partial record struct AuditRecordId(Guid Value)
{
   /// <summary>Gets whether this identifier equals <see cref="Guid.Empty"/>.</summary>
   public bool IsEmpty => Value == Guid.Empty;

   /// <summary>Gets whether this identifier holds a non-empty value.</summary>
   public bool HasValue => Value != Guid.Empty;

   /// <summary>Creates a new time-ordered UUIDv7 audit record identifier.</summary>
   public static AuditRecordId NewId()
      => new(Guid.CreateVersion7());

   /// <summary>Creates a new time-ordered UUIDv7 audit record identifier anchored at <paramref name="timestamp"/>.</summary>
   public static AuditRecordId NewId(DateTimeOffset timestamp)
      => new(Guid.CreateVersion7(timestamp));

   /// <summary>Writes the 16-byte representation of the underlying identifier into <paramref name="destination"/>.</summary>
   public bool TryWriteBytes(Span<byte> destination)
      => Value.TryWriteBytes(destination);
}
