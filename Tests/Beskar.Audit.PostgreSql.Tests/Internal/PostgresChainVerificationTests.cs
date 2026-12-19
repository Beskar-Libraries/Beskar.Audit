using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Tests.Helpers;

namespace Beskar.Audit.PostgreSql.Tests.Internal;

public sealed class PostgresChainVerificationTests
{
   private static readonly DateTimeOffset BaseUtc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   public async Task VerifyRangeAsyncSevenArgOverloadAcceptsMatchingScopeAndCheckpoint()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-42");
      using var signer = new HmacAuditCheckpointSigner("pg-seven-arg-secret-32-bytes-key", "k-7");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", scope, new AuditSequenceNumber(2), r1.Hash, hasher);
      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), r2.Hash, signer, hasher, BaseUtc.AddSeconds(2));

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r1, r2]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cp,
         signer,
         hasher);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(2);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(2));
      await Assert.That(result.HeadHash).IsEqualTo(r2.Hash);
   }

   [Test]
   public async Task VerifyRangeAsyncSevenArgOverloadRejectsMismatchedExpectedCheckpointScope()
   {
      var hasher = Sha256AuditHasher.Instance;
      var expectedScope = new AuditScopeKey("guild", "g-42");
      var otherScope = new AuditScopeKey("guild", "g-99");
      using var signer = new HmacAuditCheckpointSigner("pg-scope-mismatch-secret-32bytes", "k-sm");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", expectedScope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var cpOther = PostgresChainVerificationHelper.CreateCheckpoint(otherScope, AuditSequenceNumber.First, r1.Hash, signer, hasher, BaseUtc);

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         expectedScope,
         ToAsync([r1]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpOther,
         signer,
         hasher);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(result.VerifiedCount).IsEqualTo(0);
      await Assert.That(result.FailureDetail).Contains("scope");
   }

   [Test]
   public async Task VerifyRangeAsyncSevenArgOverloadRejectsMismatchedRecordScopeWithoutCheckpoint()
   {
      var hasher = Sha256AuditHasher.Instance;
      var expectedScope = new AuditScopeKey("guild", "g-1");
      var actualScope = new AuditScopeKey("guild", "g-2");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", actualScope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", actualScope, new AuditSequenceNumber(2), r1.Hash, hasher);

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         expectedScope,
         ToAsync([r1, r2]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(r1.Id);
      await Assert.That(result.VerifiedCount).IsEqualTo(0);
   }

   [Test]
   public async Task VerifyRangeAsyncPrecedingRangeCheckpointAnchorMatchesAndVerifiesDeltaRecords()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-anchor");
      using var signer = new HmacAuditCheckpointSigner("pg-anchor-match-secret-32-bytes!", "k-am");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", scope, new AuditSequenceNumber(2), r1.Hash, hasher);
      var r3 = CreateHashedRecord(BaseUtc.AddSeconds(2), "ev.3", scope, new AuditSequenceNumber(3), r2.Hash, hasher);

      var precedingCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), r2.Hash, signer, hasher, BaseUtc.AddSeconds(1));

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r3]),
         new AuditSequenceNumber(3),
         r2.Hash,
         precedingCp,
         signer,
         hasher);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(1);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(3));
      await Assert.That(result.HeadHash).IsEqualTo(r3.Hash);
   }

   [Test]
   public async Task VerifyRangeAsyncPrecedingRangeCheckpointFailsOnStaleSequenceOrMismatchedHeadHash()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-anchor-fail");
      using var signer = new HmacAuditCheckpointSigner("pg-anchor-fail-secret-32-bytes!!", "k-af");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", scope, new AuditSequenceNumber(2), r1.Hash, hasher);
      var r3 = CreateHashedRecord(BaseUtc.AddSeconds(2), "ev.3", scope, new AuditSequenceNumber(3), r2.Hash, hasher);

      var staleSeqCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, r1.Hash, signer, hasher, BaseUtc);
      var wrongHash = AuditHash.Parse(new string('d', 64), CultureInfo.InvariantCulture);
      var wrongHashCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), wrongHash, signer, hasher, BaseUtc.AddSeconds(1));

      var staleResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r3]),
         new AuditSequenceNumber(3),
         r2.Hash,
         staleSeqCp,
         signer,
         hasher);

      var wrongHashResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r3]),
         new AuditSequenceNumber(3),
         r2.Hash,
         wrongHashCp,
         signer,
         hasher);

      await Assert.That(staleResult.IsValid).IsFalse();
      await Assert.That(staleResult.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(staleResult.VerifiedCount).IsEqualTo(0);

      await Assert.That(wrongHashResult.IsValid).IsFalse();
      await Assert.That(wrongHashResult.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(wrongHashResult.VerifiedCount).IsEqualTo(0);
   }

   [Test]
   public async Task VerifyRangeAsyncEmptyStreamWithoutCheckpointFromGenesisAndDeltaAnchorSucceeds()
   {
      var hasher = Sha256AuditHasher.Instance;
      var anchorHash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);

      var fromGenesis = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      var fromDelta = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([]),
         new AuditSequenceNumber(5),
         anchorHash,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(fromGenesis.IsValid).IsTrue();
      await Assert.That(fromGenesis.VerifiedCount).IsEqualTo(0);
      await Assert.That(fromGenesis.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(fromGenesis.HeadHash).IsEqualTo(AuditHash.Empty);

      await Assert.That(fromDelta.IsValid).IsTrue();
      await Assert.That(fromDelta.VerifiedCount).IsEqualTo(0);
      await Assert.That(fromDelta.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));
      await Assert.That(fromDelta.HeadHash).IsEqualTo(anchorHash);
   }

   [Test]
   public async Task VerifyRangeAsyncEmptyStreamWithFutureAndMatchingPrecedingCheckpoint()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-empty");
      var anchorHash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture);
      using var signer = new HmacAuditCheckpointSigner("pg-empty-stream-secret-32-bytes!", "k-emp");

      var futureCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), anchorHash, signer, hasher, BaseUtc);
      var precedingCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(4), anchorHash, signer, hasher, BaseUtc);

      var futureResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         futureCp,
         signer,
         hasher);

      var precedingResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([]),
         new AuditSequenceNumber(5),
         anchorHash,
         precedingCp,
         signer,
         hasher);

      await Assert.That(futureResult.IsValid).IsFalse();
      await Assert.That(futureResult.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      await Assert.That(precedingResult.IsValid).IsTrue();
      await Assert.That(precedingResult.VerifiedCount).IsEqualTo(0);
      await Assert.That(precedingResult.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));
      await Assert.That(precedingResult.HeadHash).IsEqualTo(anchorHash);
   }

   [Test]
   public async Task VerifyRangeAsyncTreatsEmptyStartPreviousHashAsGenesis()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-gen");
      var r1 = CreateHashedRecord(BaseUtc, "ev.gen", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r1]),
         AuditSequenceNumber.First,
         AuditHash.Empty,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task VerifyCheckpointSignatureRejectsSignatureBase64Exceeding65536CharsAndWhitespaceZeroLength()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-siglen");
      var headHash = AuditHash.Parse(new string('1', 64), CultureInfo.InvariantCulture);
      using var signer = new HmacAuditCheckpointSigner("pg-max-sig-length-secret-32bytes", "k-len");

      var validCp = PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, headHash, signer, hasher, BaseUtc);
      var oversizedBase64 = new string('A', 65540);
      var whitespaceBase64 = "    ";

      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(validCp with { SignatureBase64 = oversizedBase64 }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(validCp with { SignatureBase64 = whitespaceBase64 }, signer, hasher)).IsFalse();
   }

   [Test]
   public async Task VerifyCheckpointSignatureHandlesPooledDecodeAbove128Bytes()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-pooled");
      var headHash = AuditHash.Parse(new string('2', 64), CultureInfo.InvariantCulture);
      var oversizedSigner = new OversizedCheckpointSigner("k-big", signatureLengthBytes: 240);

      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(10), headHash, oversizedSigner, hasher, BaseUtc);
      var tamperedBytes = Convert.FromBase64String(cp.SignatureBase64);
      tamperedBytes[0] ^= 0xFF;

      await Assert.That(Convert.FromBase64String(cp.SignatureBase64).Length).IsEqualTo(240);
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, oversizedSigner, hasher)).IsTrue();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { SignatureBase64 = Convert.ToBase64String(tamperedBytes) }, oversizedSigner, hasher)).IsFalse();
   }

   [Test]
   public async Task CreateAndVerifyCheckpointWithEcdsaSignerAndExportedPublicKeyPemSucceeds()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-ecdsa");
      var r1 = CreateHashedRecord(BaseUtc, "ev.ecdsa.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);

      using var privateSigner = new EcdsaAuditCheckpointSigner("es256-prod");
      using var publicVerifier = EcdsaAuditCheckpointSigner.FromPublicKeyPem(privateSigner.ExportPublicKeyPem(), "es256-prod");
      using var otherEcdsa = new EcdsaAuditCheckpointSigner("es256-prod");

      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, r1.Hash, privateSigner, hasher, BaseUtc);

      var validRange = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r1]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cp,
         publicVerifier,
         hasher);

      var wrongKeyRange = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r1]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cp,
         otherEcdsa,
         hasher);

      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, publicVerifier, hasher)).IsTrue();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, otherEcdsa, hasher)).IsFalse();
      await Assert.That(validRange.IsValid).IsTrue();
      await Assert.That(wrongKeyRange.IsValid).IsFalse();
      await Assert.That(wrongKeyRange.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);
   }

   [Test]
   public async Task VerifyCheckpointSignatureRejectsInvalidEcdsaSignaturePayload()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-ecdsa-bad");
      var headHash = AuditHash.Parse(new string('3', 64), CultureInfo.InvariantCulture);

      using var signer = new EcdsaAuditCheckpointSigner("es256-k");
      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, headHash, signer, hasher, BaseUtc);

      var flipped = Convert.FromBase64String(cp.SignatureBase64);
      flipped[^1] ^= 0x01;

      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(
         cp with { SignatureBase64 = Convert.ToBase64String(flipped) },
         signer,
         hasher)).IsFalse();
   }

   [Test]
   public async Task VerifyCheckpointSignatureRejectsEveryTamperedCheckpointField()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-tamper");
      var headHash = AuditHash.Parse(new string('4', 64), CultureInfo.InvariantCulture);
      var altHash = AuditHash.Parse(new string('5', 64), CultureInfo.InvariantCulture);
      using var signer = new HmacAuditCheckpointSigner("pg-tamper-field-secret-32-bytes!", "k-t");

      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(5), headHash, signer, hasher, BaseUtc);

      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, signer, hasher)).IsTrue();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { Scope = new AuditScopeKey("guild", "g-other") }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { UpToSequence = new AuditSequenceNumber(6) }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { HeadHash = altHash }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { SignedAtUtc = BaseUtc.AddSeconds(1) }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { KeyId = "k-tampered" }, signer, hasher)).IsFalse();
      await Assert.That(PostgresChainVerificationHelper.VerifyCheckpointSignature(cp with { Algorithm = AuditCheckpointAlgorithm.EcdsaP256 }, signer, hasher)).IsFalse();
   }

   [Test]
   public async Task VerifyRangeAsyncPropagatesCancellationMidStream()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-cancel");
      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", scope, new AuditSequenceNumber(2), r1.Hash, hasher);

      using var cts = new CancellationTokenSource();

      await Assert.That(async () => await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         YieldThenCancel([r1, r2], cts, cts.Token),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher,
         cts.Token)).Throws<OperationCanceledException>();
   }

   [Test]
   public async Task CreateVerifyAndVerifyRangeGuardNullArguments()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-null");
      var headHash = AuditHash.Parse(new string('6', 64), CultureInfo.InvariantCulture);
      using var signer = new HmacAuditCheckpointSigner("pg-null-guard-secret-32-bytes!!!", "k-n");
      var cp = PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, headHash, signer, hasher, BaseUtc);

      await Assert.That(() => PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, headHash, null!, hasher, BaseUtc)).Throws<ArgumentNullException>();
      await Assert.That(() => PostgresChainVerificationHelper.CreateCheckpoint(scope, AuditSequenceNumber.First, headHash, signer, null!, BaseUtc)).Throws<ArgumentNullException>();
      await Assert.That(() => PostgresChainVerificationHelper.VerifyCheckpointSignature(null!, signer, hasher)).Throws<ArgumentNullException>();
      await Assert.That(() => PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, null!, hasher)).Throws<ArgumentNullException>();
      await Assert.That(() => PostgresChainVerificationHelper.VerifyCheckpointSignature(cp, signer, null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await PostgresChainVerificationHelper.VerifyRangeAsync(null!, AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher)).Throws<ArgumentNullException>();
      await Assert.That(async () => await PostgresChainVerificationHelper.VerifyRangeAsync(scope, null!, AuditSequenceNumber.First, AuditHash.Genesis, null, null, hasher)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task VerifyRangeAsyncGlobalScopeWithCheckpointSucceedsAndRejectsScopedRecord()
   {
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("pg-global-scope-secret-32-bytes!", "k-glb");

      var globalRec = CreateHashedRecord(BaseUtc, "sys.boot", AuditScopeKey.Global, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var scopedRec = CreateHashedRecord(BaseUtc, "guild.join", new AuditScopeKey("guild", "g-1"), AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var cpGlobal = PostgresChainVerificationHelper.CreateCheckpoint(AuditScopeKey.Global, AuditSequenceNumber.First, globalRec.Hash, signer, hasher, BaseUtc);

      var valid = await PostgresChainVerificationHelper.VerifyRangeAsync(
         AuditScopeKey.Global,
         ToAsync([globalRec]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpGlobal,
         signer,
         hasher);

      var mismatched = await PostgresChainVerificationHelper.VerifyRangeAsync(
         AuditScopeKey.Global,
         ToAsync([scopedRec]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpGlobal,
         signer,
         hasher);

      await Assert.That(valid.IsValid).IsTrue();
      await Assert.That(valid.VerifiedCount).IsEqualTo(1);
      await Assert.That(mismatched.IsValid).IsFalse();
      await Assert.That(mismatched.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(mismatched.FirstInvalidRecordId).IsEqualTo(scopedRec.Id);
   }

   [Test]
   public async Task VerifyRangeAsyncUntypedScopeWithCheckpointSucceedsAndRejectsTypedRecord()
   {
      var hasher = Sha256AuditHasher.Instance;
      var untypedScope = new AuditScopeKey(null, "u-scope");
      var typedScope = new AuditScopeKey("guild", "u-scope");
      using var signer = new HmacAuditCheckpointSigner("pg-untyped-scope-secret-32bytes!", "k-unt");

      var untypedRec = CreateHashedRecord(BaseUtc, "u.1", untypedScope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var typedRec = CreateHashedRecord(BaseUtc, "t.1", typedScope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var cpUntyped = PostgresChainVerificationHelper.CreateCheckpoint(untypedScope, AuditSequenceNumber.First, untypedRec.Hash, signer, hasher, BaseUtc);

      var valid = await PostgresChainVerificationHelper.VerifyRangeAsync(
         untypedScope,
         ToAsync([untypedRec]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpUntyped,
         signer,
         hasher);

      var rejected = await PostgresChainVerificationHelper.VerifyRangeAsync(
         untypedScope,
         ToAsync([typedRec]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpUntyped,
         signer,
         hasher);

      await Assert.That(valid.IsValid).IsTrue();
      await Assert.That(rejected.IsValid).IsFalse();
      await Assert.That(rejected.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyRangeAsyncMidChainCheckpointMatchesWhileContinuingToVerifyTrailingRecords()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-mid");
      using var signer = new HmacAuditCheckpointSigner("pg-mid-chain-secret-32-bytes!!!!", "k-mid");

      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);
      var r2 = CreateHashedRecord(BaseUtc.AddSeconds(1), "ev.2", scope, new AuditSequenceNumber(2), r1.Hash, hasher);
      var r3 = CreateHashedRecord(BaseUtc.AddSeconds(2), "ev.3", scope, new AuditSequenceNumber(3), r2.Hash, hasher);
      var r4 = CreateHashedRecord(BaseUtc.AddSeconds(3), "ev.4", scope, new AuditSequenceNumber(4), r3.Hash, hasher);

      var cpAtTwo = PostgresChainVerificationHelper.CreateCheckpoint(scope, new AuditSequenceNumber(2), r2.Hash, signer, hasher, BaseUtc.AddSeconds(1));

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r1, r2, r3, r4]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         cpAtTwo,
         signer,
         hasher);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(4);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));
      await Assert.That(result.HeadHash).IsEqualTo(r4.Hash);
   }

   [Test]
   public async Task VerifyRangeAsyncRecordWithEmptyPreviousHashFailsWithPreviousHashMismatch()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-empty-prev");

      var draft = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseUtc),
         OccurredAtUtc = BaseUtc,
         EventCode = "ev.empty.prev",
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Info,
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         PayloadJson = "{}"
      };

      var digest = hasher.ComputeRecordHash(draft, AuditSequenceNumber.First, AuditHash.Genesis);
      var missingPrev = draft.WithChainStamp(AuditSequenceNumber.First, AuditHash.Empty, digest);

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([missingPrev]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(missingPrev.Id);
   }

   [Test]
   public async Task VerifyRangeAsyncWithoutCheckpointVerifierValidatesHashAnchorWithoutVerifyingSignature()
   {
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "g-nosig");
      var r1 = CreateHashedRecord(BaseUtc, "ev.1", scope, AuditSequenceNumber.First, AuditHash.Genesis, hasher);

      var unverifiedCp = new AuditCheckpoint(
         AuditCheckpointId.NewId(BaseUtc),
         scope,
         AuditSequenceNumber.First,
         r1.Hash,
         BaseUtc,
         "k-any",
         AuditCheckpointAlgorithm.HmacSha256,
         "not-verified");

      var result = await PostgresChainVerificationHelper.VerifyRangeAsync(
         scope,
         ToAsync([r1]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         unverifiedCp,
         checkpointVerifier: null,
         hasher);

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(1);
   }

   private static AuditRecord CreateHashedRecord(
      DateTimeOffset occurredAtUtc,
      string eventCode,
      AuditScopeKey scope,
      AuditSequenceNumber sequence,
      AuditHash previousHash,
      Sha256AuditHasher hasher)
   {
      var draft = new AuditRecord
      {
         Id = AuditRecordId.NewId(occurredAtUtc),
         OccurredAtUtc = occurredAtUtc,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Info,
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         PayloadJson = "{}"
      };

      var digest = hasher.ComputeRecordHash(draft, sequence, previousHash);

      return draft.WithChainStamp(sequence, previousHash, digest);
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }

   private static async IAsyncEnumerable<AuditRecord> YieldThenCancel(
      IReadOnlyList<AuditRecord> items,
      CancellationTokenSource cts,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      for (var i = 0; i < items.Count; i++)
      {
         ct.ThrowIfCancellationRequested();
         yield return items[i];

         if (i == 0)
         {
            await cts.CancelAsync();
         }
      }
   }
}
