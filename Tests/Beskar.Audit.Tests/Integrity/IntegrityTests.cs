using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;

namespace Beskar.Audit.Tests.Integrity;

public sealed class IntegrityTests
{
   [Test]
   public async Task HasherAndChainVerifierDetectValidFullDeltaAndTamperedChains()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g1");
      var baseTime = new DateTimeOffset(2026, 2, 1, 8, 0, 0, TimeSpan.Zero);
      var records = BuildChainedRecords(hasher, scope, baseTime, 4);

      await Assert.That(hasher.VerifyRecordHash(records[0])).IsTrue();

      var fullResult = await AuditChainVerifier.VerifyAsync(ToAsync(records), hasher: hasher);

      await Assert.That(fullResult.IsValid).IsTrue();
      await Assert.That(fullResult.VerifiedCount).IsEqualTo(4);
      await Assert.That(fullResult.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));
      await Assert.That(fullResult.HeadHash).IsEqualTo(records[3].Hash);

      using var hmacSigner = new HmacAuditCheckpointSigner("kms-super-secret", "hmac-k1");
      var checkpoint2 = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(2), records[1].Hash, hmacSigner, hasher, baseTime.AddMinutes(5));
      var checkpoint4 = AuditChainVerifier.CreateCheckpoint(scope, new AuditSequenceNumber(4), records[3].Hash, hmacSigner, hasher, baseTime.AddMinutes(10));

      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint2, hmacSigner, hasher)).IsTrue();

      var deltaResult = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync(records.Skip(2)),
         new AuditSequenceNumber(3),
         checkpoint2.HeadHash,
         checkpoint4,
         hmacSigner,
         hasher);

      await Assert.That(deltaResult.IsValid).IsTrue();
      await Assert.That(deltaResult.VerifiedCount).IsEqualTo(2);

      var missingHashRecords = new[]
      {
         new AuditRecord
         {
            Id = records[0].Id,
            OccurredAtUtc = records[0].OccurredAtUtc,
            EventCode = records[0].EventCode,
            EventVersion = 1,
            Category = "guild",
            Severity = AuditSeverity.Info
         }
      };

      var missingHashRes = await AuditChainVerifier.VerifyAsync(ToAsync(missingHashRecords), hasher: hasher);
      await Assert.That(missingHashRes.IsValid).IsFalse();
      await Assert.That(missingHashRes.FailureReason).IsEqualTo(AuditChainFailureReason.MissingHash);

      var gapRecords = new[] { records[0], records[2] };
      var gapRes = await AuditChainVerifier.VerifyAsync(ToAsync(gapRecords), hasher: hasher);
      await Assert.That(gapRes.IsValid).IsFalse();
      await Assert.That(gapRes.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);

      var tamperedPayload = new AuditRecord
      {
         Id = records[1].Id,
         OccurredAtUtc = records[1].OccurredAtUtc,
         EventCode = records[1].EventCode,
         EventVersion = 1,
         Category = records[1].Category,
         Severity = records[1].Severity,
         ScopeType = records[1].ScopeType,
         ScopeId = records[1].ScopeId,
         PayloadJson = "{\"tampered\":true}",
         ScopeSequence = records[1].ScopeSequence,
         PreviousHash = records[1].PreviousHash,
         Hash = records[1].Hash
      };

      var tamperRes = await AuditChainVerifier.VerifyAsync(ToAsync([records[0], tamperedPayload]), hasher: hasher);
      await Assert.That(tamperRes.IsValid).IsFalse();
      await Assert.That(tamperRes.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);

      var wrongPrev = records[1].WithChainStamp(new AuditSequenceNumber(2), AuditHash.Genesis, records[1].Hash);
      var prevRes = await AuditChainVerifier.VerifyAsync(ToAsync([records[0], wrongPrev]), hasher: hasher);
      await Assert.That(prevRes.IsValid).IsFalse();
      await Assert.That(prevRes.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);

      var shortRes = await AuditChainVerifier.VerifyAsync(ToAsync(records.Take(2)), checkpoint4, hmacSigner, hasher);
      await Assert.That(shortRes.IsValid).IsFalse();
      await Assert.That(shortRes.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      using var wrongSigner = new HmacAuditCheckpointSigner("different-secret", "hmac-k1");
      var badSigRes = await AuditChainVerifier.VerifyAsync(ToAsync(records), checkpoint4, wrongSigner, hasher);
      await Assert.That(badSigRes.IsValid).IsFalse();
      await Assert.That(badSigRes.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);
   }

   [Test]
   public async Task EcdsaAndHmacSignersSupportPemExportImportAndStateStoreConcurrency()
   {
      using var signer = new EcdsaAuditCheckpointSigner("es256-prod");
      var publicPem = signer.ExportPublicKeyPem();
      var privatePem = signer.ExportPrivateKeyPem();

      using var publicVerifier = EcdsaAuditCheckpointSigner.FromPublicKeyPem(publicPem, "es256-prod");
      using var restoredSigner = EcdsaAuditCheckpointSigner.FromPrivateKeyPem(privatePem, "es256-prod");

      var scope = new AuditScopeKey("tenant", "t1");
      var hash = AuditHash.FromBytes(new byte[32]);
      var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, AuditSequenceNumber.First, hash, restoredSigner);

      await Assert.That(AuditChainVerifier.VerifyCheckpointSignature(checkpoint, publicVerifier)).IsTrue();
      await Assert.That(publicVerifier.Verify("abc"u8, ReadOnlySpan<byte>.Empty)).IsFalse();

      using var rawHmac = new HmacAuditCheckpointSigner(new byte[32], "raw-k1");
      var sig = rawHmac.Sign("payload"u8);
      await Assert.That(rawHmac.Verify("payload"u8, sig)).IsTrue();
      await Assert.That(rawHmac.Verify("payload"u8, new byte[16])).IsFalse();

      rawHmac.Dispose();
      await Assert.That(() => rawHmac.Sign("payload"u8)).Throws<ObjectDisposedException>();
      await Assert.That(rawHmac.Verify("payload"u8, sig)).IsFalse();
      await Assert.That(() => new HmacAuditCheckpointSigner(new byte[16])).Throws<ArgumentException>();

      var stateStore = new InMemoryAuditHashStateStore();
      await Assert.That(stateStore.GetHead(scope)).IsNull();

      var computed = AuditHash.FromBytes(new byte[32]);
      stateStore.SetHead(scope, new AuditChainHead(AuditSequenceNumber.First, computed));

      var storedHead = stateStore.GetHead(scope);
      await Assert.That(storedHead).IsNotNull();
      await Assert.That(storedHead!.Value.LastSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(storedHead.Value.LastHash).IsEqualTo(computed);

      stateStore.Clear();
      await Assert.That(stateStore.GetHead(scope)).IsNull();
   }

   private static List<AuditRecord> BuildChainedRecords(
      Sha256AuditHasher hasher,
      AuditScopeKey scope,
      DateTimeOffset startUtc,
      int count)
   {
      var list = new List<AuditRecord>(count);
      var prev = AuditHash.Genesis;

      for (var i = 1; i <= count; i++)
      {
         var ts = startUtc.AddSeconds(i);
         var seq = new AuditSequenceNumber(i);
         var raw = new AuditRecord
         {
            Id = AuditRecordId.NewId(ts),
            OccurredAtUtc = ts,
            EventCode = "guild.step",
            EventVersion = 1,
            Category = "guild",
            Severity = AuditSeverity.Info,
            ScopeType = scope.ScopeType,
            ScopeId = scope.ScopeId,
            PayloadJson = $"{{\"step\":{i}}}"
         };

         var digest = hasher.ComputeRecordHash(raw, seq, prev);
         var stamped = raw.WithChainStamp(seq, prev, digest);

         list.Add(stamped);
         prev = digest;
      }

      return list;
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IEnumerable<AuditRecord> source)
   {
      foreach (var item in source)
      {
         yield return item;
      }

      await Task.CompletedTask;
   }
}
