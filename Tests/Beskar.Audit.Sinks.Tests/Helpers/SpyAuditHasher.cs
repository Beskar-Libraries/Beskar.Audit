using System.Buffers;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class SpyAuditHasher : IAuditHasher
{
   private int _computeCount;

   public int ComputeCount => Volatile.Read(ref _computeCount);

   public AuditHash ComputeRecordHash(
      AuditRecord record,
      AuditSequenceNumber sequence,
      AuditHash previousHash)
   {
      Interlocked.Increment(ref _computeCount);
      return DefaultAuditHasher.Instance.ComputeRecordHash(record, sequence, previousHash);
   }

   public bool VerifyRecordHash(AuditRecord record)
      => DefaultAuditHasher.Instance.VerifyRecordHash(record);

   public void WriteCheckpointPayload(
      IBufferWriter<byte> writer,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc)
      => DefaultAuditHasher.Instance.WriteCheckpointPayload(writer, scope, upToSequence, headHash, signedAtUtc);
}
