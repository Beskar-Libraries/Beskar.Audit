using System.Buffers;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Extensions;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Creates and verifies signed chain checkpoints and performs full or incremental O(delta) hash-chain verification.
/// </summary>
public static class AuditChainVerifier
{
   private const int StackSignatureThreshold = 128;

   /// <summary>Creates a cryptographically signed checkpoint anchoring a scope's chain head.</summary>
   public static AuditCheckpoint CreateCheckpoint(
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      IAuditCheckpointSigner signer,
      IAuditHasher? hasher = null,
      DateTimeOffset? signedAtUtc = null)
   {
      ArgumentNullException.ThrowIfNull(signer);

      var effectiveHasher = hasher ?? Sha256AuditHasher.Instance;
      var timestamp = signedAtUtc ?? DateTimeOffset.UtcNow;
      var payloadBuffer = new ArrayBufferWriter<byte>(256);

      WriteSignedCheckpointPayload(
         payloadBuffer,
         effectiveHasher,
         scope,
         upToSequence,
         headHash,
         timestamp,
         signer.KeyId,
         signer.Algorithm);

      var signature = signer.Sign(payloadBuffer.WrittenSpan);

      return new AuditCheckpoint(
         AuditCheckpointId.NewId(timestamp),
         scope,
         upToSequence,
         headHash,
         timestamp,
         signer.KeyId,
         signer.Algorithm,
         Convert.ToBase64String(signature));
   }

   /// <summary>Verifies the cryptographic signature and metadata binding of <paramref name="checkpoint"/>.</summary>
   public static bool VerifyCheckpointSignature(
      AuditCheckpoint checkpoint,
      IAuditCheckpointSigner verifier,
      IAuditHasher? hasher = null)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);
      ArgumentNullException.ThrowIfNull(verifier);

      if (checkpoint.Algorithm != verifier.Algorithm
         || !string.Equals(checkpoint.KeyId, verifier.KeyId, StringComparison.Ordinal))
      {
         return false;
      }

      var base64Span = checkpoint.SignatureBase64.AsSpan();

      if (base64Span.IsEmpty)
      {
         return false;
      }

      var maxBytes = ((base64Span.Length + 3) / 4) * 3;
      Span<byte> stackBuffer = stackalloc byte[StackSignatureThreshold];
      using var signatureOwner = maxBytes <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..maxBytes])
         : new SpanOwner<byte>(maxBytes, clearArray: false);

      if (!Convert.TryFromBase64Chars(base64Span, signatureOwner.Span, out var signatureLength)
         || signatureLength == 0)
      {
         return false;
      }

      var effectiveHasher = hasher ?? Sha256AuditHasher.Instance;
      var payloadBuffer = new ArrayBufferWriter<byte>(256);

      WriteSignedCheckpointPayload(
         payloadBuffer,
         effectiveHasher,
         checkpoint.Scope,
         checkpoint.UpToSequence,
         checkpoint.HeadHash,
         checkpoint.SignedAtUtc,
         checkpoint.KeyId,
         checkpoint.Algorithm);

      return verifier.Verify(payloadBuffer.WrittenSpan, signatureOwner.Span[..signatureLength]);
   }

   /// <summary>Verifies a complete scope hash chain starting from genesis sequence <c>1</c>.</summary>
   public static ValueTask<AuditChainVerificationResult> VerifyAsync(
      IAsyncEnumerable<AuditRecord> orderedAscendingRecords,
      AuditCheckpoint? expectedCheckpoint = null,
      IAuditCheckpointSigner? checkpointVerifier = null,
      IAuditHasher? hasher = null,
      CancellationToken ct = default)
      => VerifyRangeAsync(
         orderedAscendingRecords,
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint,
         checkpointVerifier,
         hasher,
         ct);

   /// <summary>
   /// Incrementally verifies an ascending slice of a scope's chain starting from <paramref name="startSequence"/>
   /// and <paramref name="startPreviousHash"/>, enabling O(delta) verification from a trusted checkpoint.
   /// </summary>
   public static async ValueTask<AuditChainVerificationResult> VerifyRangeAsync(
      IAsyncEnumerable<AuditRecord> orderedAscendingRecords,
      AuditSequenceNumber startSequence,
      AuditHash startPreviousHash,
      AuditCheckpoint? expectedCheckpoint = null,
      IAuditCheckpointSigner? checkpointVerifier = null,
      IAuditHasher? hasher = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(orderedAscendingRecords);

      if (startSequence.Value < 1)
      {
         throw new ArgumentOutOfRangeException(nameof(startSequence), "Start sequence must be >= 1.");
      }

      var effectiveHasher = hasher ?? Sha256AuditHasher.Instance;
      var expectedPrevious = startPreviousHash.IsEmpty ? AuditHash.Genesis : startPreviousHash;
      var lastSequence = new AuditSequenceNumber(startSequence.Value - 1);
      var lastHash = startSequence.Value > 1 ? expectedPrevious : AuditHash.Empty;

      if (expectedCheckpoint is not null
         && checkpointVerifier is not null
         && !VerifyCheckpointSignature(expectedCheckpoint, checkpointVerifier, effectiveHasher))
      {
         return AuditChainVerificationResult.Failed(
            0,
            lastSequence,
            lastHash,
            null,
            AuditChainFailureReason.InvalidSignature,
            "Checkpoint cryptographic signature verification failed.");
      }

      var expectedSequence = startSequence;
      var verifiedCount = 0;
      var checkpointMatched = expectedCheckpoint is null || expectedCheckpoint.UpToSequence < startSequence;

      await foreach (var record in orderedAscendingRecords.WithCancellation(ct).ConfigureAwait(false))
      {
         if (record.Hash.IsEmpty)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.MissingHash,
               $"Record {record.Id} is missing its computed hash.");
         }

         if (!record.ScopeSequence.IsGenesis && record.ScopeSequence != expectedSequence)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               $"Expected sequence {expectedSequence.Value}, found {record.ScopeSequence.Value}.");
         }

         var effectiveSequence = record.ScopeSequence.IsGenesis ? expectedSequence : record.ScopeSequence;
         var actualPrevious = record.PreviousHash.IsEmpty ? AuditHash.Genesis : record.PreviousHash;

         if (!actualPrevious.Equals(expectedPrevious))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.PreviousHashMismatch,
               $"PreviousHash mismatch at sequence {effectiveSequence.Value}.");
         }

         var recomputed = effectiveHasher.ComputeRecordHash(record, effectiveSequence, actualPrevious);

         if (!recomputed.Equals(record.Hash))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.HashMismatch,
               $"Tampering detected at sequence {effectiveSequence.Value}: digest mismatch.");
         }

         verifiedCount++;
         lastSequence = effectiveSequence;
         lastHash = record.Hash;
         expectedPrevious = record.Hash;
         expectedSequence = effectiveSequence.Next();

         if (expectedCheckpoint is not null && effectiveSequence == expectedCheckpoint.UpToSequence)
         {
            if (!record.Hash.Equals(expectedCheckpoint.HeadHash))
            {
               return AuditChainVerificationResult.Failed(
                  verifiedCount - 1,
                  lastSequence,
                  lastHash,
                  record.Id,
                  AuditChainFailureReason.CheckpointMismatch,
                  $"Digest at sequence {effectiveSequence.Value} does not match anchored checkpoint HeadHash.");
            }

            checkpointMatched = true;
         }
      }

      if (!checkpointMatched)
      {
         return AuditChainVerificationResult.Failed(
            verifiedCount,
            lastSequence,
            lastHash,
            null,
            AuditChainFailureReason.CheckpointMismatch,
            $"Chain ended at sequence {lastSequence.Value} before anchored checkpoint sequence {expectedCheckpoint!.UpToSequence.Value}.");
      }

      return AuditChainVerificationResult.Valid(verifiedCount, lastSequence, lastHash);
   }

   private static void WriteSignedCheckpointPayload(
      IBufferWriter<byte> writer,
      IAuditHasher hasher,
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      DateTimeOffset signedAtUtc,
      string keyId,
      AuditCheckpointAlgorithm algorithm)
   {
      hasher.WriteCheckpointPayload(writer, scope, upToSequence, headHash, signedAtUtc);

      var keyIdBytes = Encoding.UTF8.GetByteCount(keyId);
      var tailSpan = writer.GetSpan(4 + keyIdBytes + 1);

      keyIdBytes.WriteBigEndian(tailSpan);
      Encoding.UTF8.GetBytes(keyId.AsSpan(), tailSpan.Slice(4, keyIdBytes));

      tailSpan[4 + keyIdBytes] = (byte)algorithm;
      writer.Advance(4 + keyIdBytes + 1);
   }
}
