using System.Buffers;
using System.Globalization;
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
   private const int MaxPendingReorderWindow = 1024;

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

      var maxBytesLong = (((long)base64Span.Length + 3L) / 4L) * 3L;

      if (maxBytesLong > int.MaxValue)
      {
         return false;
      }

      var maxBytes = (int)maxBytesLong;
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
      var checkpointMatched = expectedCheckpoint is null;
      AuditScopeKey? expectedScope = expectedCheckpoint?.Scope;

      if (expectedCheckpoint is not null && expectedCheckpoint.UpToSequence < startSequence)
      {
         if (expectedCheckpoint.UpToSequence.Value != startSequence.Value - 1
            || !expectedPrevious.Equals(expectedCheckpoint.HeadHash))
         {
            return AuditChainVerificationResult.Failed(
               0,
               lastSequence,
               lastHash,
               null,
               AuditChainFailureReason.CheckpointMismatch,
               "Incremental range anchor does not match the preceding checkpoint sequence or HeadHash.");
         }

         checkpointMatched = true;
      }

      Dictionary<long, AuditRecord>? pending = null;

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
               string.Create(CultureInfo.InvariantCulture, $"Record {record.Id.Value} is missing its computed hash."));
         }

         if (record.ScopeSequence == expectedSequence)
         {
            var failure = VerifyNextRecord(
               record,
               effectiveHasher,
               expectedCheckpoint,
               ref expectedScope,
               ref expectedSequence,
               ref expectedPrevious,
               ref lastSequence,
               ref lastHash,
               ref verifiedCount,
               ref checkpointMatched);

            if (failure.HasValue)
            {
               return failure.Value;
            }

            while (pending is not null && pending.Remove(expectedSequence.Value, out var queued))
            {
               var queuedFailure = VerifyNextRecord(
                  queued,
                  effectiveHasher,
                  expectedCheckpoint,
                  ref expectedScope,
                  ref expectedSequence,
                  ref expectedPrevious,
                  ref lastSequence,
                  ref lastHash,
                  ref verifiedCount,
                  ref checkpointMatched);

               if (queuedFailure.HasValue)
               {
                  return queuedFailure.Value;
               }
            }

            continue;
         }

         if (expectedScope.HasValue && record.ScopeKey != expectedScope.Value)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.CheckpointMismatch,
               string.Create(CultureInfo.InvariantCulture, $"Record {record.Id.Value} belongs to scope '{record.ScopeKey}' instead of expected scope '{expectedScope.Value}'."));
         }

         if (record.ScopeSequence < expectedSequence)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               string.Create(CultureInfo.InvariantCulture, $"Expected sequence {expectedSequence.Value}, found {record.ScopeSequence.Value}."));
         }

         pending ??= new Dictionary<long, AuditRecord>(4);

         if (!pending.TryAdd(record.ScopeSequence.Value, record))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               string.Create(CultureInfo.InvariantCulture, $"Duplicate sequence {record.ScopeSequence.Value} encountered while expecting sequence {expectedSequence.Value}."));
         }

         if (pending.Count > MaxPendingReorderWindow)
         {
            var lowestOverflow = FindLowestSequenceRecord(pending);

            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               lowestOverflow.Id,
               AuditChainFailureReason.SequenceGap,
               string.Create(CultureInfo.InvariantCulture, $"Expected sequence {expectedSequence.Value}, found {lowestOverflow.ScopeSequence.Value}."));
         }
      }

      if (pending is { Count: > 0 })
      {
         var lowestPending = FindLowestSequenceRecord(pending);

         return AuditChainVerificationResult.Failed(
            verifiedCount,
            lastSequence,
            lastHash,
            lowestPending.Id,
            AuditChainFailureReason.SequenceGap,
            string.Create(CultureInfo.InvariantCulture, $"Expected sequence {expectedSequence.Value}, found {lowestPending.ScopeSequence.Value}."));
      }

      if (!checkpointMatched)
      {
         return AuditChainVerificationResult.Failed(
            verifiedCount,
            lastSequence,
            lastHash,
            null,
            AuditChainFailureReason.CheckpointMismatch,
            string.Create(CultureInfo.InvariantCulture, $"Chain ended at sequence {lastSequence.Value} before anchored checkpoint sequence {expectedCheckpoint!.UpToSequence.Value}."));
      }

      return AuditChainVerificationResult.Valid(verifiedCount, lastSequence, lastHash);
   }

   private static AuditChainVerificationResult? VerifyNextRecord(
      AuditRecord record,
      IAuditHasher effectiveHasher,
      AuditCheckpoint? expectedCheckpoint,
      ref AuditScopeKey? expectedScope,
      ref AuditSequenceNumber expectedSequence,
      ref AuditHash expectedPrevious,
      ref AuditSequenceNumber lastSequence,
      ref AuditHash lastHash,
      ref int verifiedCount,
      ref bool checkpointMatched)
   {
      if (expectedScope.HasValue)
      {
         if (record.ScopeKey != expectedScope.Value)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.CheckpointMismatch,
               string.Create(CultureInfo.InvariantCulture, $"Record {record.Id.Value} belongs to scope '{record.ScopeKey}' instead of expected scope '{expectedScope.Value}'."));
         }
      }
      else
      {
         expectedScope = record.ScopeKey;
      }

      if (record.PreviousHash.IsEmpty || !record.PreviousHash.Equals(expectedPrevious))
      {
         return AuditChainVerificationResult.Failed(
            verifiedCount,
            lastSequence,
            lastHash,
            record.Id,
            AuditChainFailureReason.PreviousHashMismatch,
            string.Create(CultureInfo.InvariantCulture, $"PreviousHash mismatch at sequence {record.ScopeSequence.Value}."));
      }

      var recomputed = effectiveHasher.ComputeRecordHash(record, record.ScopeSequence, record.PreviousHash);

      if (!recomputed.Equals(record.Hash))
      {
         return AuditChainVerificationResult.Failed(
            verifiedCount,
            lastSequence,
            lastHash,
            record.Id,
            AuditChainFailureReason.HashMismatch,
            string.Create(CultureInfo.InvariantCulture, $"Tampering detected at sequence {record.ScopeSequence.Value}: digest mismatch."));
      }

      if (expectedCheckpoint is not null && record.ScopeSequence == expectedCheckpoint.UpToSequence)
      {
         if (!record.Hash.Equals(expectedCheckpoint.HeadHash))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.CheckpointMismatch,
               string.Create(CultureInfo.InvariantCulture, $"Digest at sequence {record.ScopeSequence.Value} does not match anchored checkpoint HeadHash."));
         }

         checkpointMatched = true;
      }

      verifiedCount++;
      lastSequence = record.ScopeSequence;
      lastHash = record.Hash;
      expectedPrevious = record.Hash;
      expectedSequence = record.ScopeSequence.Next();

      return null;
   }

   private static AuditRecord FindLowestSequenceRecord(Dictionary<long, AuditRecord> pending)
   {
      AuditRecord? lowest = null;

      foreach (var entry in pending)
      {
         if (lowest is null || entry.Key < lowest.ScopeSequence.Value)
         {
            lowest = entry.Value;
         }
      }

      return lowest!;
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
