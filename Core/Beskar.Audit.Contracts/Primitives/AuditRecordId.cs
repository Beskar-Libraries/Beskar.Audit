using Beskar.Memory.Code.TypeIdGenerator.Attributes;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed unique identifier for a persisted audit record.
/// </summary>
[TypeSafeId]
public readonly partial record struct AuditRecordId(Guid Value)
{
   private const ulong MonotonicSequenceMask = 0x03FF_FFFFUL;
   private static long _monotonicSequence;

   /// <summary>Gets whether this identifier equals <see cref="Guid.Empty"/>.</summary>
   public bool IsEmpty => Value == Guid.Empty;

   /// <summary>Gets whether this identifier holds a non-empty value.</summary>
   public bool HasValue => Value != Guid.Empty;

   /// <summary>Creates a new time-ordered UUIDv7 audit record identifier.</summary>
   public static AuditRecordId NewId()
      => NewId(DateTimeOffset.UtcNow);

   /// <summary>Creates a new time-ordered UUIDv7 audit record identifier anchored at <paramref name="timestamp"/>.</summary>
   public static AuditRecordId NewId(DateTimeOffset timestamp)
   {
      var guid = Guid.CreateVersion7(timestamp);

      Span<byte> bytes = stackalloc byte[16];
      guid.TryWriteBytes(bytes, bigEndian: true, out _);

      var sequence = (ulong)Interlocked.Increment(ref _monotonicSequence) & MonotonicSequenceMask;

      bytes[6] = (byte)(0x70 | ((sequence >> 22) & 0x0F));
      bytes[7] = (byte)((sequence >> 14) & 0xFF);
      bytes[8] = (byte)(0x80 | ((sequence >> 8) & 0x3F));
      bytes[9] = (byte)(sequence & 0xFF);

      return new AuditRecordId(new Guid(bytes, bigEndian: true));
   }

   /// <summary>Writes the 16-byte representation of the underlying identifier into <paramref name="destination"/>.</summary>
   public bool TryWriteBytes(Span<byte> destination)
      => Value.TryWriteBytes(destination);
}
