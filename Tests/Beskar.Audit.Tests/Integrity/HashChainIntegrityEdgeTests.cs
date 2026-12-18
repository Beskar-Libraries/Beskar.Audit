using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Integrity;

public sealed class HashChainIntegrityEdgeTests
{
   [Test]
   public async Task RecordHashDetectsTamperingOfClientIpAndMessage()
   {
      var now = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var hasher = Sha256AuditHasher.Instance;
      var id = AuditRecordId.NewId(now);

      var draft = new AuditRecord
      {
         Id = id,
         OccurredAtUtc = now,
         EventCode = "auth.login.failed",
         EventVersion = 1,
         Category = "auth",
         Severity = AuditSeverity.Warning,
         ScopeType = "tenant",
         ScopeId = "t-1",
         ActorId = "u-1",
         Message = "Failed login from hostile IP",
         ClientIp = "198.51.100.77",
         UserAgent = "AttackScript/1.0",
         PayloadJson = """{"attempt":5}"""
      };

      var hash = hasher.ComputeRecordHash(draft, AuditSequenceNumber.First, AuditHash.Genesis);

      var tampered = new AuditRecord
      {
         Id = id,
         OccurredAtUtc = now,
         EventCode = "auth.login.failed",
         EventVersion = 1,
         Category = "auth",
         Severity = AuditSeverity.Warning,
         ScopeType = "tenant",
         ScopeId = "t-1",
         ActorId = "u-1",
         Message = "Routine health check",
         ClientIp = "10.0.0.1",
         UserAgent = "HealthProbe/1.0",
         PayloadJson = """{"attempt":5}""",
         ScopeSequence = AuditSequenceNumber.First,
         PreviousHash = AuditHash.Genesis,
         Hash = hash
      };

      await Assert.That(hasher.VerifyRecordHash(tampered)).IsFalse();
   }

   [Test]
   public async Task ChainVerifierRejectsRecordWhoseScopeSequenceWasZeroed()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var first = await recorder.RecordRawAsync("guild.action.1", "guild", "g-1");
      var second = await recorder.RecordRawAsync("guild.action.2", "guild", "g-1");

      var zeroedFirst = first.WithChainStamp(AuditSequenceNumber.Genesis, first.PreviousHash, first.Hash);
      var result = await AuditChainVerifier.VerifyAsync(ToAsync([zeroedFirst, second]));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
   }

   [Test]
   public async Task ChainVerifierRejectsIncrementalRangeWhenStartPreviousHashDisagreesWithAnchorCheckpoint()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var r1 = await recorder.RecordRawAsync("guild.action.1", "guild", "g-1");
      var r2 = await recorder.RecordRawAsync("guild.action.2", "guild", "g-1");

      using var signer = new HmacAuditCheckpointSigner("checkpoint-secret-key-32-bytes!!", "k-1");
      var checkpoint1 = AuditChainVerifier.CreateCheckpoint(
         new AuditScopeKey("guild", "g-1"),
         r1.ScopeSequence,
         r1.Hash,
         signer,
         Sha256AuditHasher.Instance,
         clock.GetUtcNow());

      var forgedPrev = AuditHash.Parse(new string('f', 64), CultureInfo.InvariantCulture);
      var forgedR2Hash = Sha256AuditHasher.Instance.ComputeRecordHash(r2, new AuditSequenceNumber(2), forgedPrev);
      var forgedR2 = r2.WithChainStamp(new AuditSequenceNumber(2), forgedPrev, forgedR2Hash);

      var result = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync([forgedR2]),
         new AuditSequenceNumber(2),
         forgedPrev,
         expectedCheckpoint: checkpoint1,
         checkpointVerifier: signer);

      await Assert.That(result.IsValid).IsFalse();
   }

   [Test]
   public async Task ChainVerifierRejectsMixedScopesAndWrongScopeCheckpoint()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var g1r1 = await recorder.RecordRawAsync("guild.action.1", "guild", "g-1");
      var g2r1 = await recorder.RecordRawAsync("guild.action.1", "guild", "g-2");
      var g2r2 = await recorder.RecordRawAsync("guild.action.2", "guild", "g-2");

      using var signer = new HmacAuditCheckpointSigner("checkpoint-secret-key-32-bytes!!", "k-1");
      var checkpointG1 = AuditChainVerifier.CreateCheckpoint(
         new AuditScopeKey("guild", "g-1"),
         g1r1.ScopeSequence,
         g1r1.Hash,
         signer,
         Sha256AuditHasher.Instance,
         clock.GetUtcNow());

      var result = await AuditChainVerifier.VerifyRangeAsync(
         ToAsync([g2r2]),
         new AuditSequenceNumber(2),
         g2r1.Hash,
         expectedCheckpoint: checkpointG1,
         checkpointVerifier: signer);

      await Assert.That(result.IsValid).IsFalse();
   }

   [Test]
   public async Task AuditRecorderDoesNotAdvanceHashChainHeadWhenSinkWriteFails()
   {
      var clock = new DeterministicTimeProvider();
      var store = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var flaky = new FailingFirstWriteSink(store, failCount: 1);

      var recorder = new AuditRecorder(
         flaky,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      await Assert.That(async () => await recorder.RecordRawAsync("guild.failed", "guild", "g-1"))
         .Throws<IOException>();

      var persisted = await recorder.RecordRawAsync("guild.succeeded", "guild", "g-1");
      var verification = await store.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

      await Assert.That(persisted.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(persisted.PreviousHash).IsEqualTo(AuditHash.Genesis);
      await Assert.That(verification.IsValid).IsTrue();
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
