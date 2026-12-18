using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Integrity failure reason reported during tamper-evident hash-chain verification.
/// </summary>
[FastEnum]
public enum AuditChainFailureReason : byte
{
   /// <summary>No integrity failure was detected.</summary>
   None = 0,

   /// <summary>A record in the chain is missing its computed hash.</summary>
   MissingHash = 1,

   /// <summary>Per-scope sequence numbers are non-contiguous or out of order.</summary>
   SequenceGap = 2,

   /// <summary>A record's previous hash does not match the preceding record's hash.</summary>
   PreviousHashMismatch = 3,

   /// <summary>Recomputed payload hash does not match the persisted hash.</summary>
   HashMismatch = 4,

   /// <summary>Chain head does not match an anchored checkpoint.</summary>
   CheckpointMismatch = 5,

   /// <summary>Anchored checkpoint cryptographic signature failed verification.</summary>
   InvalidSignature = 6
}
