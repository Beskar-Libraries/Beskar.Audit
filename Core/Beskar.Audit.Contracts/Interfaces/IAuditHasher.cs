using System.Buffers;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Computes and verifies tamper-evident cryptographic digests for audit records and signed checkpoints.
/// </summary>
public interface IAuditHasher
{
   /// <summary>Computes the canonical cryptographic hash sealing <paramref name="record"/> at <paramref name="sequence"/>.</summary>
   public AuditHash ComputeRecordHash(
      AuditRecord record,
      AuditSequenceNumber sequence,
      AuditHash previousHash);

   /// <summary>Verifies that <paramref name="record"/>'s stored <see cref="AuditRecord.Hash"/> matches its recomputed digest.</summary>
   public bool VerifyRecordHash(AuditRecord record);

   /// <summary>Writes the canonical binary payload signed by an <see cref="IAuditCheckpointSigner"/> into <paramref name="writer"/>.</summary>
   public void WriteCheckpointPayload(
      IBufferWriter<byte> writer,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc);
}
