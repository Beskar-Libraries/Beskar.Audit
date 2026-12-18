using Beskar.Memory.Code.TypeIdGenerator.Attributes;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed unique identifier linking events recorded within the same grouped audit operation scope.
/// </summary>
[TypeSafeId]
public readonly partial record struct AuditOperationId(Guid Value)
{
   /// <summary>Gets whether this identifier equals <see cref="Guid.Empty"/>.</summary>
   public bool IsEmpty => Value == Guid.Empty;

   /// <summary>Gets whether this identifier holds a non-empty value.</summary>
   public bool HasValue => Value != Guid.Empty;

   /// <summary>Creates a new time-ordered UUIDv7 operation identifier.</summary>
   public static AuditOperationId NewId()
      => new(Guid.CreateVersion7());

   /// <summary>Creates a new time-ordered UUIDv7 operation identifier anchored at <paramref name="timestamp"/>.</summary>
   public static AuditOperationId NewId(DateTimeOffset timestamp)
      => new(Guid.CreateVersion7(timestamp));
}
