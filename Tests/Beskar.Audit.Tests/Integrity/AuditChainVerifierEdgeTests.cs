using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Integrity;

public sealed class AuditChainVerifierEdgeTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 6, 10, 8, 0, 0, TimeSpan.Zero);

   private static List<AuditRecord> BuildChain(AuditScopeKey scope, int count, DateTimeOffset? start = null)
   {
      var list = new List<AuditRecord>(count);
      var prev = AuditHash.Genesis;
      var t0 = start ?? BaseTime;

      for (var i = 1; i <= count; i++)
      {
         var ts = t0.AddSeconds(i);
         var seq = new AuditSequenceNumber(i);
         var raw = new AuditRecord
         {
            Id = AuditRecordId.NewId(ts),
            OccurredAtUtc = ts,
            EventCode = "chain.step",
            EventVersion = 1,
            Category = "chain",
            Severity = AuditSeverity.Info,
            ScopeType = scope.ScopeType,
            ScopeId = scope.ScopeId,
            PayloadJson = $"{{\"i\":{i}}}"
         };

         var digest = Sha256AuditHasher.Instance.ComputeRecordHash(raw, seq, prev);
         list.Add(raw.WithChainStamp(seq, prev, digest));
         prev = digest;
      }

      return list;
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(
      IEnumerable<AuditRecord> records,
      [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
   {
      foreach (var record in records)
      {
         ct.ThrowIfCancellationRequested();
         yield return record;
      }

      await Task.CompletedTask;
   }

   [Test]
   public async Task VerifyCheckpointSignatureRejectsAlgorithmAndKeyIdMismatches()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var head = AuditHash.FromBytes(new byte[32]);

      using var hmac = new HmacAuditCheckpointSigner("secret-key", "shared-id");
      using var ecdsa = new EcdsaAuditCheckpointSigner("shared-id");
      using var differentKeyId = new HmacAuditCheckpointSigner("secret-key", "other-id");

      var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, AuditSequenceNumber.First, head, hmac, signedAtUtc: BaseTime);

      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint, ecdsa)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint, differentKeyId)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint with { Algorithm = AuditCheckpointAlgorithm.EcdsaP256 }, hmac)).IsFalse();
   }

   [Test]
   public async Task VerifyCheckpointSignatureRejectsEmptyMalformedZeroLengthAndOversizedBase64()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var head = AuditHash.FromBytes(new byte[32]);

      using var hmac = new HmacAuditCheckpointSigner("secret-key", "k1");
      var valid = AuditChainVerifier.CreateCheckpoint(scope, AuditSequenceNumber.First, head, hmac, signedAtUtc: BaseTime);

      var oversizedBase64 = Convert.ToBase64String(new byte[256]);

      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(valid with { SignatureBase64 = string.Empty }, hmac)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(valid with { SignatureBase64 = "!!!not-base64!!!" }, hmac)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(valid with { SignatureBase64 = "   " }, hmac)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(valid with { SignatureBase64 = oversizedBase64 }, hmac)).IsFalse();
   }

   [Test]
   public async Task VerifyCheckpointSignatureDetectsTamperedMetadataFields()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var head = AuditHash.FromBytes(new byte[32]);
      var otherHead = AuditHash.FromBytes(Enumerable.Repeat((byte)0xAB, 32).ToArray());

      using var ecdsa = new EcdsaAuditCheckpointSigner("es-meta");
      var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(5), head, ecdsa, signedAtUtc: BaseTime);

      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint, ecdsa)).IsTrue();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint with { Scope = new AuditScopeKey("tenant", "t-2") }, ecdsa)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint with { UpToSequence = new AuditSequenceNumber(6) }, ecdsa)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint with { HeadHash = otherHead }, ecdsa)).IsFalse();
      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint with { SignedAtUtc = BaseTime.AddTicks(1) }, ecdsa)).IsFalse();
   }

   [Test]
   public async Task VerifyCheckpointSignatureAndCreateCheckpointThrowOnNullArguments()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var head = AuditHash.FromBytes(new byte[32]);
      using var hmac = new HmacAuditCheckpointSigner("secret-key", "k1");
      var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, AuditSequenceNumber.First, head, hmac, signedAtUtc: BaseTime);

      await Assert.That(() => AuditChainVerifier.CreateCheckpoint(scope, AuditSequenceNumber.First, head, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditChainVerifier.VerifyCheckpointSignature(null!, hmac)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditChainVerifier.VerifyCheckpointSignature(checkpoint, null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task VerifyRangeAsyncRejectsInvalidStartSequenceAndNullStream()
   {
      await Assert.That(async () => await AuditChainVerifier.VerifyRangeAsync(
            null!,
            AuditSequenceNumber.First,
            AuditHash.Genesis))
         .Throws<ArgumentNullException>();

      await Assert.That(async () => await AuditChainVerifier.VerifyRangeAsync(
            ToAsync([]),
            AuditSequenceNumber.Genesis,
            AuditHash.Genesis))
         .Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task VerifyRangeAsyncOnEmptyStreamHandlesWithAndWithoutCheckpoint()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var records = BuildChain(scope, 2);
      using var hmac = new HmacAuditCheckpointSigner("secret-empty", "k1");

      var emptyNoCheckpoint = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync([]),
         AuditSequenceNumber.First,
         AuditHash.Genesis);

      await Assert.That(emptyNoCheckpoint.IsValid).IsTrue();
      await Assert.That(emptyNoCheckpoint.VerifiedCount).IsEqualTo(0);
      await Assert.That(emptyNoCheckpoint.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);

      var cp1 = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(1), records[0].Hash, hmac, signedAtUtc: BaseTime);

      var emptyMissingCheckpoint = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync([]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: cp1,
         checkpointVerifier: hmac);

      await Assert.That(emptyMissingCheckpoint.IsValid).IsFalse();
      await Assert.That(emptyMissingCheckpoint.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      var emptyAnchorMatches = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync([]),
         new AuditSequenceNumber(2),
         records[0].Hash,
         expectedCheckpoint: cp1,
         checkpointVerifier: hmac);

      await Assert.That(emptyAnchorMatches.IsValid).IsTrue();
      await Assert.That(emptyAnchorMatches.VerifiedCount).IsEqualTo(0);
      await Assert.That(emptyAnchorMatches.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(1));
      await Assert.That(emptyAnchorMatches.HeadHash).IsEqualTo(records[0].Hash);
   }

   [Test]
   public async Task VerifyRangeAsyncDetectsInRangeCheckpointHeadHashMismatch()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var records = BuildChain(scope, 3);
      var wrongHead = AuditHash.FromBytes(Enumerable.Repeat((byte)0x55, 32).ToArray());

      using var hmac = new HmacAuditCheckpointSigner("secret-inrange", "k1");
      var badCheckpoint = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(2), wrongHead, hmac, signedAtUtc: BaseTime);

      var result = await AuditChainVerifier.VerifyAsync(
         ToAsync(records),
         expectedCheckpoint: badCheckpoint,
         checkpointVerifier: hmac);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(records[1].Id);
   }

   [Test]
   public async Task VerifyRangeAsyncDetectsAnchorCheckpointSequenceGap()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var records = BuildChain(scope, 4);

      using var hmac = new HmacAuditCheckpointSigner("secret-gap", "k1");
      var cp1 = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(1), records[0].Hash, hmac, signedAtUtc: BaseTime);

      var result = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync(records.Skip(2)),
         new AuditSequenceNumber(3),
         records[1].Hash,
         expectedCheckpoint: cp1,
         checkpointVerifier: hmac);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyRangeAsyncDetectsMixedScopesWithoutCheckpoint()
   {
      var scopeA = new AuditScopeKey("tenant", "a");
      var scopeB = new AuditScopeKey("tenant", "b");

      var chainA = BuildChain(scopeA, 1);
      var rawB = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime.AddSeconds(2)),
         OccurredAtUtc = BaseTime.AddSeconds(2),
         EventCode = "chain.step",
         EventVersion = 1,
         Category = "chain",
         Severity = AuditSeverity.Info,
         ScopeType = scopeB.ScopeType,
         ScopeId = scopeB.ScopeId,
         PayloadJson = "{\"i\":2}"
      };

      var digestB = Sha256AuditHasher.Instance.ComputeRecordHash(rawB, new AuditSequenceNumber(2), chainA[0].Hash);
      var mixedB = rawB.WithChainStamp(new AuditSequenceNumber(2), chainA[0].Hash, digestB);

      var result = await AuditChainVerifier.VerifyAsync(ToAsync([chainA[0], mixedB]));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(mixedB.Id);
   }

   [Test]
   public async Task VerifyRangeAsyncVerifiesCheckpointHashEvenWithoutSignatureVerifier()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var records = BuildChain(scope, 2);
      using var hmac = new HmacAuditCheckpointSigner("secret-noverify", "k1");
      var cp2 = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(2), records[1].Hash, hmac, signedAtUtc: BaseTime);

      var validWithoutVerifier = await AuditChainVerifier.VerifyAsync(
         ToAsync(records),
         expectedCheckpoint: cp2,
         checkpointVerifier: null);

      await Assert.That(validWithoutVerifier.IsValid).IsTrue();

      var forgedCp = cp2 with { HeadHash = AuditHash.Genesis };
      var mismatchWithoutVerifier = await AuditChainVerifier.VerifyAsync(
         ToAsync(records),
         expectedCheckpoint: forgedCp,
         checkpointVerifier: null);

      await Assert.That(mismatchWithoutVerifier.IsValid).IsFalse();
      await Assert.That(mismatchWithoutVerifier.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyRangeAsyncHonorsMidStreamCancellation()
   {
      var scope = new AuditScopeKey("tenant", "t-1");
      var records = BuildChain(scope, 5);
      using var cts = new CancellationTokenSource();

      async IAsyncEnumerable<AuditRecord> CancellingStream(
         [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
      {
         for (var i = 0; i < records.Count; i++)
         {
            ct.ThrowIfCancellationRequested();
            yield return records[i];

            if (i == 1)
            {
               cts.Cancel();
            }
         }

         await Task.CompletedTask;
      }

      await Assert.That(async () => await AuditChainVerifier.VerifyAsync(CancellingStream(cts.Token), ct: cts.Token))
         .Throws<OperationCanceledException>();
   }

   [Test]
   public async Task VerifyAsyncSucceedsWhenRecordsArriveOutOfSequenceOrder()
   {
      var scope = new AuditScopeKey("tenant", "t-reorder");
      var records = BuildChain(scope, 5);
      using var hmac = new HmacAuditCheckpointSigner("secret-reorder", "k1");
      var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(5), records[4].Hash, hmac, signedAtUtc: BaseTime);

      AuditRecord[] shuffled = [records[0], records[2], records[1], records[4], records[3]];

      var result = await AuditChainVerifier.VerifyAsync(ToAsync(shuffled), checkpoint, hmac);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(5);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(5));
      await Assert.That(result.HeadHash).IsEqualTo(records[4].Hash);
   }

   [Test]
   public async Task VerifyAsyncSucceedsWhenQueryingFrozenClockOperationRecords()
   {
      var clock = new DeterministicTimeProvider(BaseTime);
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var scope = new AuditScopeKey("guild", "g-frozen");

      await using (var op = recorder.BeginOperation("guild.batch", "guild", "g-frozen", "u-mod"))
      {
         await recorder.RecordRawAsync("guild.step.1", "guild", "g-frozen", "u-mod");
         await recorder.RecordRawAsync("guild.step.2", "guild", "g-frozen", "u-mod");
         await recorder.RecordRawAsync("guild.step.3", "guild", "g-frozen", "u-mod");
      }

      var result = await AuditChainVerifier.VerifyAsync(
         sink.QueryAsync(new AuditQuery
         {
            ScopeType = scope.ScopeType,
            ScopeId = scope.ScopeId,
            SortDirection = AuditSortDirection.Ascending,
            Limit = 0
         }));

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(4);
   }

   [Test]
   public async Task VerifyAsyncRejectsDuplicateBufferedSequence()
   {
      var scope = new AuditScopeKey("tenant", "t-dup");
      var records = BuildChain(scope, 3);

      AuditRecord[] duplicated = [records[0], records[2], records[2], records[1]];

      var result = await AuditChainVerifier.VerifyAsync(ToAsync(duplicated));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(records[2].Id);
   }

   [Test]
   public async Task VerifyAsyncReportsLowestPendingRecordOnRealSequenceGap()
   {
      var scope = new AuditScopeKey("tenant", "t-gap");
      var records = BuildChain(scope, 4);

      AuditRecord[] gapped = [records[0], records[3], records[2]];

      var result = await AuditChainVerifier.VerifyAsync(ToAsync(gapped));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
      await Assert.That(result.VerifiedCount).IsEqualTo(1);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(records[2].Id);
   }

   [Test]
   public async Task VerifyAsyncDetectsTamperedRecordInsideOutOfOrderWindow()
   {
      var scope = new AuditScopeKey("tenant", "t-tamper");
      var records = BuildChain(scope, 3);

      var tamperedThird = new AuditRecord
      {
         Id = records[2].Id,
         OccurredAtUtc = records[2].OccurredAtUtc,
         EventCode = records[2].EventCode,
         EventVersion = records[2].EventVersion,
         Category = records[2].Category,
         Severity = records[2].Severity,
         ScopeType = records[2].ScopeType,
         ScopeId = records[2].ScopeId,
         PayloadJson = "{\"i\":999}",
         ScopeSequence = records[2].ScopeSequence,
         PreviousHash = records[2].PreviousHash,
         Hash = records[2].Hash
      };

      AuditRecord[] shuffledTampered = [records[0], tamperedThird, records[1]];

      var result = await AuditChainVerifier.VerifyAsync(ToAsync(shuffledTampered));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
      await Assert.That(result.VerifiedCount).IsEqualTo(2);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(tamperedThird.Id);
   }
}
