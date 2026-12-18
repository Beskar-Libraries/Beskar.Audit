namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Tracks the latest tamper-evident sequence number and head digest for an audit scope chain.
/// </summary>
public readonly record struct AuditChainHead(AuditSequenceNumber LastSequence, AuditHash LastHash)
{
   /// <summary>Initial genesis head preceding the first chained audit record in a scope.</summary>
   public static AuditChainHead Genesis { get; } = new(AuditSequenceNumber.Genesis, AuditHash.Genesis);

   /// <summary>Gets whether this head represents the genesis state before any chained record.</summary>
   public bool IsGenesis => LastSequence.IsGenesis && LastHash.IsGenesis;
}
