using System.Buffers;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Canonical length-prefixed SHA-256 audit chain hasher backed by <see cref="DefaultAuditHasher"/>.
/// </summary>
public sealed class Sha256AuditHasher : IAuditHasher
{
   /// <summary>Shared stateless SHA-256 hasher instance.</summary>
   public static Sha256AuditHasher Instance { get; } = new();

   /// <inheritdoc />
   public AuditHash ComputeRecordHash(
      AuditRecord record,
      AuditSequenceNumber sequence,
      AuditHash previousHash)
      => DefaultAuditHasher.Instance.ComputeRecordHash(record, sequence, previousHash);

   /// <inheritdoc />
   public bool VerifyRecordHash(AuditRecord record)
      => DefaultAuditHasher.Instance.VerifyRecordHash(record);

   /// <inheritdoc />
   public void WriteCheckpointPayload(
      IBufferWriter<byte> writer,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc)
      => DefaultAuditHasher.Instance.WriteCheckpointPayload(writer, scope, upToSequence, headHash, signedAtUtc);
}
