using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Tests.Helpers;

namespace Beskar.Audit.PostgreSql.Tests.Internal;

public sealed class PostgresPagingAndChainHelperTests
{
   [Test]
   public async Task PostgresAuditPagingHandlesDefaultLimitHasMoreCursorAndExactFit()
   {
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var r1 = CreateRecord(t0, "ev.1");
      var r2 = CreateRecord(t0.AddSeconds(1), "ev.2");
      var r3 = CreateRecord(t0.AddSeconds(2), "ev.3");

      var stub = new StubAuditReader([r1, r2, r3]);

      var pageWithMore = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = 2 });
      await Assert.That(pageWithMore.Items.Count).IsEqualTo(2);
      await Assert.That(pageWithMore.HasMore).IsTrue();
      await Assert.That(pageWithMore.NextCursor).IsEqualTo(AuditCursor.From(r2.OccurredAtUtc, r2.Id));
      await Assert.That(stub.LastQuery!.Limit).IsEqualTo(3);

      var exactFit = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = 3 });
      await Assert.That(exactFit.Items.Count).IsEqualTo(3);
      await Assert.That(exactFit.HasMore).IsFalse();
      await Assert.That(exactFit.NextCursor).IsNull();

      var defaultLimitPage = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = 0 });
      await Assert.That(stub.LastQuery!.Limit).IsEqualTo(51);
      await Assert.That(defaultLimitPage.Items.Count).IsEqualTo(3);
   }

   [Test]
   public async Task PostgresChainVerificationHelperVerifiesSignaturesFullDeltaAndAllFailureModes()
   {
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "pg-1");

      using var hmacSigner = new HmacAuditCheckpointSigner("pg-checkpoint-secret-key-32bytes", "k-pg");
      using var wrongKeySigner = new HmacAuditCheckpointSigner("pg-checkpoint-secret-key-32bytes", "k-other");
      using var ecdsaSigner = new EcdsaAuditCheckpointSigner("k-pg");

      var d1 = CreateRecord(t0, "ev.1");
      var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
      var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

      var d2 = CreateRecord(t0.AddSeconds(1), "ev.2");
      var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
      var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

      var d3 = CreateRecord(t0.AddSeconds(2), "ev.3");
      var h3 = hasher.ComputeRecordHash(d3, new AuditSequenceNumber(3), h2);
      var r3 = d3.WithChainStamp(new AuditSequenceNumber(3), h2, h3);

      var cp2 = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), h2, hmacSigner, hasher, t0.AddSeconds(1));

      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp2, hmacSigner, hasher)).IsTrue();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp2, wrongKeySigner, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp2, ecdsaSigner, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp2 with { SignatureBase64 = "" }, hmacSigner, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp2 with { SignatureBase64 = "!!!not-base64!!!" }, hmacSigner, hasher)).IsFalse();

      var fullValid = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r1, r2, r3]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cp2,
         hmacSigner,
         hasher);

      await Assert.That(fullValid.IsValid).IsTrue();
      await Assert.That(fullValid.VerifiedCount).IsEqualTo(3);

      var deltaValid = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r3]),
         new AuditSequenceNumber(3),
         h2,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(deltaValid.IsValid).IsTrue();
      await Assert.That(deltaValid.VerifiedCount).IsEqualTo(1);
      await Assert.That(deltaValid.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(3));

      await Assert.That(async () => await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r1]),
         AuditSequenceNumber.Genesis,
         AuditHash.Genesis,
         null,
         null,
         hasher)).Throws<ArgumentOutOfRangeException>();

      var defaultHasherValid = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r1, r2]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cp2,
         hmacSigner,
         hasher: null);

      await Assert.That(defaultHasherValid.IsValid).IsTrue();
      await Assert.That(defaultHasherValid.VerifiedCount).IsEqualTo(2);

      var badSig = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1]), AuditSequenceNumber.First, AuditHash.Genesis, cp2, wrongKeySigner, hasher);
      await Assert.That(badSig.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);

      var missingHash = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([d1]), AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher);
      await Assert.That(missingHash.FailureReason).IsEqualTo(AuditChainFailureReason.MissingHash);

      var seqGap = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1, r3]), AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher);
      await Assert.That(seqGap.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);

      var wrongPrev = AuditHash.Parse(new string('c', 64), CultureInfo.InvariantCulture);
      var badPrev = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1, d2.WithChainStamp(new AuditSequenceNumber(2), wrongPrev, h2)]), AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher);
      await Assert.That(badPrev.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);

      var tampered = CreateRecord(t0.AddSeconds(1), "ev.tampered").WithChainStamp(new AuditSequenceNumber(2), h1, h2);
      var hashMismatch = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1, tampered]), AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher);
      await Assert.That(hashMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);

      var cpWrongHead = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), wrongPrev, hmacSigner, hasher, t0);
      var cpDigestMismatch = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1, r2]), AuditSequenceNumber.First, AuditHash.Genesis, cpWrongHead, hmacSigner, hasher);
      await Assert.That(cpDigestMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      var cpTruncated = await PostgresChainVerificationHelper.VerifyRangeAsync(ToAsync([r1]), AuditSequenceNumber.First, AuditHash.Genesis, cp2, hmacSigner, hasher);
      await Assert.That(cpTruncated.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   private static AuditRecord CreateRecord(DateTimeOffset occurredAtUtc, string eventCode)
      => new()
      {
         Id = AuditRecordId.NewId(occurredAtUtc),
         OccurredAtUtc = occurredAtUtc,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "pg-1",
         PayloadJson = "{}"
      };

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
