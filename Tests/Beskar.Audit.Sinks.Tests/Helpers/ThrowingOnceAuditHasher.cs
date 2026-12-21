using System.Buffers;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Tests.Helpers;

internal sealed class ThrowingOnceAuditHasher(IAuditHasher inner) : IAuditHasher
{
   private int _failed;

   public AuditHash ComputeRecordHash(AuditRecord record, AuditSequenceNumber sequence, AuditHash previousHash)
   {
      if (Interlocked.Exchange(ref _failed, 1) == 0)
      {
         throw new InvalidOperationException("Simulated hasher failure.");
      }

      return inner.ComputeRecordHash(record, sequence, previousHash);
   }

   public bool VerifyRecordHash(AuditRecord record)
      => inner.VerifyRecordHash(record);

   public void WriteCheckpointPayload(
      IBufferWriter<byte> writer,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc)
      => inner.WriteCheckpointPayload(writer, scope, upToSequence, headHash, signedAtUtc);
}
