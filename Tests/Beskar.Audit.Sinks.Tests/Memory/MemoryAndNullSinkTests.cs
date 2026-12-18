using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Memory;

public sealed class MemoryAndNullSinkTests
{
   [Test]
   public async Task NullAuditSinkDiscardsSingleAndBatchWrites()
   {
      var clock = new DeterministicTimeProvider();
      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await NullAuditSink.Instance.WriteAsync(record);
      await NullAuditSink.Instance.WriteBatchAsync([record]);

      await Assert.That(NullAuditSink.Instance).IsNotNull();
   }

   [Test]
   public async Task InMemorySinkSupportsBoundedEvictionFullFilteringKeysetPagingPurgeAndCheckpoints()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(maxRecords: 5, hasher: Sha256AuditHasher.Instance);

      var opId = AuditOperationId.NewId(clock.GetUtcNow());
      var t0 = clock.GetUtcNow();

      await sink.WriteAsync(TestRecordFactory.Create(t0, eventCode: "ev.old", category: "old", severity: AuditSeverity.Trace));

      clock.Advance(TimeSpan.FromSeconds(1));
      var t1 = clock.GetUtcNow();

      await sink.WriteBatchAsync([]);
      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(
            t1,
            eventCode: "guild.kick",
            category: "moderation",
            severity: AuditSeverity.Warning,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-mod",
            targetId: "u-bad",
            subjectId: "sub-bad",
            message: "Kicked spammer",
            payloadJson: """{"reason":"flood"}""",
            extraJson: """{"ticket":"T-10"}""",
            operationId: opId),
         TestRecordFactory.Create(
            t1.AddSeconds(1),
            eventCode: "guild.ban",
            category: "security",
            severity: AuditSeverity.Security,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-mod",
            targetId: "u-bad",
            subjectId: "sub-bad",
            message: "Banned raid",
            payloadJson: """{"permanent":true}""",
            correlationId: opId.Value.ToString("N")),
         TestRecordFactory.Create(
            t1.AddSeconds(2),
            eventCode: "guild.note",
            category: "moderation",
            severity: AuditSeverity.Info,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-helper",
            targetId: "u-other"),
         TestRecordFactory.Create(
            t1.AddSeconds(3),
            eventCode: "billing.invoice",
            category: "billing",
            severity: AuditSeverity.Notice,
            scopeType: "tenant",
            scopeId: "t-9",
            actorId: "u-bill",
            targetId: "inv-1"),
         TestRecordFactory.Create(
            t1.AddSeconds(4),
            eventCode: "guild.warn",
            category: "moderation",
            severity: AuditSeverity.Notice,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-mod",
            targetId: "u-warn")
      ]);

      await Assert.That(sink.Count).IsEqualTo(5);
      await Assert.That(sink.Snapshot().Any(r => r.EventCode == "ev.old")).IsFalse();

      var filtered = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "GUILD",
         ScopeId = "g-1",
         ActorId = "u-mod",
         TargetId = "u-bad",
         SubjectId = "sub-bad",
         Category = "MODERATION",
         OperationId = opId,
         MinSeverity = AuditSeverity.Warning,
         FromUtc = t1,
         ToUtc = t1.AddSeconds(2),
         EventCodes = ["guild.kick", "guild.ban"],
         SearchText = "T-10"
      });

      await Assert.That(filtered.Items.Count).IsEqualTo(1);
      await Assert.That(filtered.Items[0].EventCode).IsEqualTo("guild.kick");

      var opCount = await sink.CountAsync(new AuditQuery { OperationId = opId });
      await Assert.That(opCount).IsEqualTo(2);

      var page1 = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Limit = 2
      });

      await Assert.That(page1.Items.Count).IsEqualTo(2);
      await Assert.That(page1.HasMore).IsTrue();
      await Assert.That(page1.NextCursor).IsNotNull();

      var page2 = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Cursor = page1.NextCursor,
         Limit = 2
      });

      await Assert.That(page2.Items.Count).IsEqualTo(2);
      await Assert.That(page2.HasMore).IsFalse();

      var descPage = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Descending,
         Limit = 2
      });

      var descPage2 = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Descending,
         Cursor = descPage.NextCursor,
         Limit = 2
      });

      await Assert.That(descPage.Items[0].OccurredAtUtc).IsGreaterThan(descPage2.Items[0].OccurredAtUtc);

      var offsetPage = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Offset = 1,
         Limit = 2
      });

      await Assert.That(offsetPage.Items[0].Id).IsEqualTo(page1.Items[1].Id);

      var scope = new AuditScopeKey("guild", "g-1");
      var cp2 = new AuditCheckpoint(AuditCheckpointId.NewId(t1), scope, new AuditSequenceNumber(2), AuditHash.Genesis, t1, "k1", AuditCheckpointAlgorithm.HmacSha256, "AA==");
      var cp1 = new AuditCheckpoint(AuditCheckpointId.NewId(t1), scope, new AuditSequenceNumber(1), AuditHash.Genesis, t1, "k1", AuditCheckpointAlgorithm.HmacSha256, "AA==");

      await sink.SaveCheckpointAsync(cp2);
      await sink.SaveCheckpointAsync(cp1);

      var latest = await sink.GetLatestCheckpointAsync(scope);
      await Assert.That(latest!.UpToSequence).IsEqualTo(new AuditSequenceNumber(2));

      var orderedCheckpoints = new List<AuditSequenceNumber>();

      await foreach (var cp in sink.GetCheckpointsAsync(scope))
      {
         orderedCheckpoints.Add(cp.UpToSequence);
      }

      await Assert.That(orderedCheckpoints.SequenceEqual([new AuditSequenceNumber(1), new AuditSequenceNumber(2)])).IsTrue();
      await Assert.That(await sink.GetLatestCheckpointAsync(new AuditScopeKey("guild", "missing"))).IsNull();

      var policy = new AuditRetentionPolicy
      {
         DefaultRetention = TimeSpan.FromDays(1)
      };

      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
      policy.SeverityRetention[AuditSeverity.Notice] = TimeSpan.FromDays(1);
      policy.SeverityRetention[AuditSeverity.Warning] = TimeSpan.FromDays(1);
      policy.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);
      policy.CategoryRetention["billing"] = TimeSpan.FromDays(365);

      var purged = await sink.PurgeExpiredAsync(policy, nowUtc: t1.AddDays(10));
      await Assert.That(purged).IsEqualTo(3);
      await Assert.That(sink.Count).IsEqualTo(2);

      sink.Clear();
      await Assert.That(sink.Count).IsEqualTo(0);
   }

   [Test]
   public async Task InMemorySinkChainVerificationDetectsMissingHashSequenceGapPreviousMismatchAndTamper()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var scope = new AuditScopeKey("guild", "chain-1");
      var now = clock.GetUtcNow();

      var sink = new InMemoryAuditSink(hasher: hasher);
      var r1Draft = TestRecordFactory.Create(now, scopeType: "guild", scopeId: "chain-1", eventCode: "ev.1");
      var h1 = hasher.ComputeRecordHash(r1Draft, AuditSequenceNumber.First, AuditHash.Genesis);
      var r1 = r1Draft.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

      var r2Draft = TestRecordFactory.Create(now, scopeType: "guild", scopeId: "chain-1", eventCode: "ev.2");
      var h2 = hasher.ComputeRecordHash(r2Draft, new AuditSequenceNumber(2), h1);
      var r2 = r2Draft.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

      await sink.WriteBatchAsync([r2, r1]);
      var valid = await sink.VerifyChainAsync(scope);
      await Assert.That(valid.IsValid).IsTrue();
      await Assert.That(valid.VerifiedCount).IsEqualTo(2);

      sink.Clear();
      await sink.WriteAsync(r1Draft);
      var missingHash = await sink.VerifyChainAsync(scope);
      await Assert.That(missingHash.FailureReason).IsEqualTo(AuditChainFailureReason.MissingHash);

      sink.Clear();
      var r3Gap = r2Draft.WithChainStamp(new AuditSequenceNumber(3), h1, h2);
      await sink.WriteBatchAsync([r1, r3Gap]);
      var seqGap = await sink.VerifyChainAsync(scope);
      await Assert.That(seqGap.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);

      sink.Clear();
      var wrongPrev = AuditHash.Parse(new string('f', 64), CultureInfo.InvariantCulture);
      var r2BadPrev = r2Draft.WithChainStamp(new AuditSequenceNumber(2), wrongPrev, h2);
      await sink.WriteBatchAsync([r1, r2BadPrev]);
      var prevMismatch = await sink.VerifyChainAsync(scope);
      await Assert.That(prevMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);

      sink.Clear();
      var r2Tampered = TestRecordFactory.Create(
         now,
         scopeType: "guild",
         scopeId: "chain-1",
         eventCode: "ev.2.tampered",
         scopeSequence: new AuditSequenceNumber(2),
         previousHash: h1,
         hash: h2);
      await sink.WriteBatchAsync([r1, r2Tampered]);
      var hashMismatch = await sink.VerifyChainAsync(scope);
      await Assert.That(hashMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
   }
}
