using Beskar.Memory.Code.TypeIdGenerator.Attributes;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed monotonic per-scope sequence number used for tamper-evident hash chaining.
/// </summary>
[TypeSafeId]
public readonly partial record struct AuditSequenceNumber(long Value)
{
   /// <summary>Genesis sequence number (<c>0</c>) preceding the first chained record in a scope.</summary>
   public static AuditSequenceNumber Genesis { get; } = new(0);

   /// <summary>First valid chained record sequence number (<c>1</c>).</summary>
   public static AuditSequenceNumber First { get; } = new(1);

   /// <summary>Gets whether this sequence number represents the unchained or genesis state (<c>0</c>).</summary>
   public bool IsGenesis => Value == 0;

   /// <summary>Returns the next strictly increasing sequence number.</summary>
   public AuditSequenceNumber Next()
      => new(checked(Value + 1));
}
