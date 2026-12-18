using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Extensions;
using Beskar.Memory.Writers;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Canonical length-prefixed SHA-256 audit chain hasher backed by stack-first <see cref="BufferWriter{T}"/>.
/// </summary>
public sealed class Sha256AuditHasher : IAuditHasher
{
   private const int StackBufferLength = 512;
   private static ReadOnlySpan<byte> RecordDomainTag => "beskar.audit.record.v1"u8;
   private static ReadOnlySpan<byte> CheckpointDomainTag => "beskar.audit.ckpt.v1"u8;

   /// <summary>Shared stateless SHA-256 hasher instance.</summary>
   public static Sha256AuditHasher Instance { get; } = new();

   /// <inheritdoc />
   public AuditHash ComputeRecordHash(
      AuditRecord record,
      AuditSequenceNumber sequence,
      AuditHash previousHash)
   {
      ArgumentNullException.ThrowIfNull(record);

      var effectivePrevious = previousHash.IsEmpty ? AuditHash.Genesis : previousHash;
      var buffer = new BufferWriter<byte>(stackalloc byte[StackBufferLength]);

      try
      {
         WriteLengthPrefixedBytes(ref buffer, RecordDomainTag);
         WriteLengthPrefixedUtf8(ref buffer, effectivePrevious.Value);

         sequence.Value.WriteBigEndian(ref buffer);
         record.OccurredAtUtc.UtcTicks.WriteBigEndian(ref buffer);

         WriteLengthPrefixedUtf8(ref buffer, record.EventCode);
         record.EventVersion.WriteBigEndian(ref buffer);

         WriteLengthPrefixedUtf8(ref buffer, record.Category);
         buffer.Add((byte)record.Severity);

         WriteLengthPrefixedUtf8(ref buffer, record.ScopeType);
         WriteLengthPrefixedUtf8(ref buffer, record.ScopeId);
         WriteLengthPrefixedUtf8(ref buffer, record.ActorId);
         WriteLengthPrefixedUtf8(ref buffer, record.TargetId);
         WriteLengthPrefixedUtf8(ref buffer, record.SubjectId);
         WriteLengthPrefixedBytes(ref buffer, record.PayloadUtf8.Span);
         WriteLengthPrefixedBytes(ref buffer, record.ExtraUtf8.Span);

         Span<byte> digest = stackalloc byte[AuditHash.ByteLength];
         SHA256.HashData(buffer.WrittenSpan, digest);

         return AuditHash.FromBytes(digest);
      }
      finally
      {
         buffer.Dispose();
      }
   }

   /// <inheritdoc />
   public bool VerifyRecordHash(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (record.Hash.IsEmpty)
      {
         return false;
      }

      var recomputed = ComputeRecordHash(record, record.ScopeSequence, record.PreviousHash);
      return recomputed.Equals(record.Hash);
   }

   /// <inheritdoc />
   public void WriteCheckpointPayload(
      IBufferWriter<byte> writer,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc)
   {
      ArgumentNullException.ThrowIfNull(writer);

      var buffer = new BufferWriter<byte>(stackalloc byte[256]);

      try
      {
         WriteLengthPrefixedBytes(ref buffer, CheckpointDomainTag);
         WriteLengthPrefixedUtf8(ref buffer, scope.ScopeType);
         WriteLengthPrefixedUtf8(ref buffer, scope.ScopeId);
         upToSequence.Value.WriteBigEndian(ref buffer);

         WriteLengthPrefixedUtf8(ref buffer, headHash.Value);
         signedAtUtc.UtcTicks.WriteBigEndian(ref buffer);

         var written = buffer.WrittenSpan;
         var destination = writer.GetSpan(written.Length);

         written.CopyTo(destination);
         writer.Advance(written.Length);
      }
      finally
      {
         buffer.Dispose();
      }
   }

   private static void WriteLengthPrefixedUtf8(ref BufferWriter<byte> buffer, string? value)
   {
      if (value is null)
      {
         (-1).WriteBigEndian(ref buffer);
         return;
      }

      var byteCount = Encoding.UTF8.GetByteCount(value);
      byteCount.WriteBigEndian(ref buffer);

      if (byteCount > 0)
      {
         var destination = buffer.AcquireSpan(byteCount);
         Encoding.UTF8.GetBytes(value.AsSpan(), destination);
      }
   }

   private static void WriteLengthPrefixedBytes(ref BufferWriter<byte> buffer, ReadOnlySpan<byte> data)
   {
      if (data.IsEmpty)
      {
         (-1).WriteBigEndian(ref buffer);
         return;
      }

      data.Length.WriteBigEndian(ref buffer);
      buffer.Write(data);
   }
}
