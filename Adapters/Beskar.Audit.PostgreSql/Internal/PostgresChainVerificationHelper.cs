using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Extensions;
using Beskar.Memory.Owners;

namespace Beskar.Audit.PostgreSql.Internal;

internal static class PostgresChainVerificationHelper
{
   private const int StackSignatureThreshold = 128;
   private const int MaxSignatureBase64Length = 65536;
   private const int InitialPayloadCapacity = 256;

   public static AuditCheckpoint CreateCheckpoint(
      AuditScopeKey scope,
      AuditSequenceNumber upToSequence,
      AuditHash headHash,
      IAuditCheckpointSigner signer,
      IAuditHasher hasher,
      DateTimeOffset signedAtUtc)
   {
      ArgumentNullException.ThrowIfNull(signer);
      ArgumentNullException.ThrowIfNull(hasher);

      var payloadBuffer = new ArrayBufferWriter<byte>(InitialPayloadCapacity);

      WriteSignedCheckpointPayload(
         payloadBuffer,
         hasher,
         scope,
         upToSequence,
         headHash,
         signedAtUtc,
         signer.KeyId,
         signer.Algorithm);

      var signature = signer.Sign(payloadBuffer.WrittenSpan);

      return new AuditCheckpoint(
         AuditCheckpointId.NewId(signedAtUtc),
         scope,
         upToSequence,
         headHash,
         signedAtUtc,
         signer.KeyId,
         signer.Algorithm,
         Convert.ToBase64String(signature));
   }

   public static bool VerifyCheckpointSignature(
      AuditCheckpoint checkpoint,
      IAuditCheckpointSigner verifier,
      IAuditHasher hasher)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);
      ArgumentNullException.ThrowIfNull(verifier);
      ArgumentNullException.ThrowIfNull(hasher);

      if (checkpoint.Algorithm != verifier.Algorithm
         || !string.Equals(checkpoint.KeyId, verifier.KeyId, StringComparison.Ordinal))
      {
         return false;
      }

      var base64Span = checkpoint.SignatureBase64.AsSpan();

      if (base64Span.IsEmpty || base64Span.Length > MaxSignatureBase64Length)
      {
         return false;
      }

      var maxBytes = (int)((((long)base64Span.Length + 3L) / 4L) * 3L);
      Span<byte> stackBuffer = stackalloc byte[StackSignatureThreshold];

      using var signatureOwner = maxBytes <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..maxBytes])
         : new SpanOwner<byte>(maxBytes, clearArray: false);

      if (!Convert.TryFromBase64Chars(base64Span, signatureOwner.Span, out var signatureLength)
         || signatureLength == 0)
      {
         return false;
      }

      var payloadBuffer = new ArrayBufferWriter<byte>(InitialPayloadCapacity);

      WriteSignedCheckpointPayload(
         payloadBuffer,
         hasher,
         checkpoint.Scope,
         checkpoint.UpToSequence,
         checkpoint.HeadHash,
         checkpoint.SignedAtUtc,
         checkpoint.KeyId,
         checkpoint.Algorithm);

      return verifier.Verify(payloadBuffer.WrittenSpan, signatureOwner.Span[..signatureLength]);
   }

   public static ValueTask<AuditChainVerificationResult> VerifyRangeAsync(
      IAsyncEnumerable<AuditRecord> orderedAscendingRecords,
      AuditSequenceNumber startSequence,
      AuditHash startPreviousHash,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier,
      IAuditHasher? hasher,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(orderedAscendingRecords);

      return VerifyRangeCoreAsync(
         expectedScope: null,
         WrapRecordsAsync(orderedAscendingRecords, ct),
         startSequence,
         startPreviousHash,
         expectedCheckpoint,
         checkpointVerifier,
         hasher,
         ct);
   }

   public static ValueTask<AuditChainVerificationResult> VerifyRangeAsync(
      AuditScopeKey expectedScope,
      IAsyncEnumerable<AuditRecord> orderedAscendingRecords,
      AuditSequenceNumber startSequence,
      AuditHash startPreviousHash,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier,
      IAuditHasher? hasher,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(orderedAscendingRecords);

      return VerifyRangeCoreAsync(
         expectedScope,
         WrapRecordsAsync(orderedAscendingRecords, ct),
         startSequence,
         startPreviousHash,
         expectedCheckpoint,
         checkpointVerifier,
         hasher,
         ct);
   }

   public static ValueTask<AuditChainVerificationResult> VerifyCheckedRangeAsync(
      AuditScopeKey expectedScope,
      IAsyncEnumerable<PostgresVerifiedRecord> orderedAscendingRecords,
      AuditSequenceNumber startSequence,
      AuditHash startPreviousHash,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier,
      IAuditHasher? hasher,
      CancellationToken ct = default)
      => VerifyRangeCoreAsync(
         expectedScope,
         orderedAscendingRecords,
         startSequence,
         startPreviousHash,
         expectedCheckpoint,
         checkpointVerifier,
         hasher,
         ct);

   private static async ValueTask<AuditChainVerificationResult> VerifyRangeCoreAsync(
      AuditScopeKey? expectedScope,
      IAsyncEnumerable<PostgresVerifiedRecord> orderedAscendingRecords,
      AuditSequenceNumber startSequence,
      AuditHash startPreviousHash,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier,
      IAuditHasher? hasher,
      CancellationToken ct)
   {
      ArgumentNullException.ThrowIfNull(orderedAscendingRecords);

      if (startSequence.Value < 1)
      {
         throw new ArgumentOutOfRangeException(nameof(startSequence), "Start sequence must be >= 1.");
      }

      var effectiveHasher = hasher ?? DefaultAuditHasher.Instance;
      var expectedPrevious = startPreviousHash.IsEmpty ? AuditHash.Genesis : startPreviousHash;
      var lastSequence = new AuditSequenceNumber(startSequence.Value - 1);
      var lastHash = startSequence.Value > 1 ? expectedPrevious : AuditHash.Empty;

      if (expectedCheckpoint is not null)
      {
         if (expectedScope.HasValue && !expectedCheckpoint.Scope.Equals(expectedScope.Value))
         {
            return AuditChainVerificationResult.Failed(
               0,
               lastSequence,
               lastHash,
               null,
               AuditChainFailureReason.CheckpointMismatch,
               "Expected checkpoint scope does not match the verified chain scope.");
         }

         if (checkpointVerifier is not null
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
      }

      var checkpointMatched = expectedCheckpoint is null;

      if (expectedCheckpoint is not null && expectedCheckpoint.UpToSequence < startSequence)
      {
         if (expectedCheckpoint.UpToSequence.Value != startSequence.Value - 1
            || !expectedCheckpoint.HeadHash.Equals(expectedPrevious))
         {
            return AuditChainVerificationResult.Failed(
               0,
               lastSequence,
               lastHash,
               null,
               AuditChainFailureReason.CheckpointMismatch,
               "Checkpoint precedes verified range and does not match the starting chain anchor.");
         }

         checkpointMatched = true;
      }

      var requiredScope = expectedCheckpoint?.Scope ?? expectedScope;
      var expectedSequence = startSequence;
      var verifiedCount = 0;

      await foreach (var item in orderedAscendingRecords.WithCancellation(ct).ConfigureAwait(false))
      {
         var record = item.Record;

         if (item.HasInvalidSeverity)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.HashMismatch,
               string.Create(CultureInfo.InvariantCulture, $"Tampering detected at sequence {record.ScopeSequence.Value}: undefined severity value."));
         }

         if (requiredScope.HasValue)
         {
            if (!record.ScopeKey.Equals(requiredScope.Value))
            {
               return AuditChainVerificationResult.Failed(
                  verifiedCount,
                  lastSequence,
                  lastHash,
                  record.Id,
                  AuditChainFailureReason.CheckpointMismatch,
                  expectedCheckpoint is not null
                     ? "Record scope does not match the expected checkpoint scope."
                     : "Record scope does not match the expected chain scope.");
            }
         }
         else
         {
            requiredScope = record.ScopeKey;
         }

         if (record.Hash.IsEmpty)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.MissingHash,
               string.Create(CultureInfo.InvariantCulture, $"Record {record.Id} is missing its computed hash."));
         }

         if (record.ScopeSequence != expectedSequence)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               string.Create(CultureInfo.InvariantCulture, $"Expected sequence {expectedSequence.Value}, found {record.ScopeSequence.Value}."));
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

   private static async IAsyncEnumerable<PostgresVerifiedRecord> WrapRecordsAsync(
      IAsyncEnumerable<AuditRecord> records,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      await foreach (var record in records.WithCancellation(ct).ConfigureAwait(false))
      {
         yield return new PostgresVerifiedRecord(record, !record.Severity.IsFastDefined());
      }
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
