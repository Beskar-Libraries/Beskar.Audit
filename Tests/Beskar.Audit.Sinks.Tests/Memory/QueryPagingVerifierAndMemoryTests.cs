using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Memory;

public sealed class QueryPagingVerifierAndMemoryTests
{
   [Test]
   public async Task QueryMatcherRejectsNonMatchingIndividualFiltersIncludingCaseSensitivity()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var opId = AuditOperationId.NewId(clock.GetUtcNow());
      var otherOpId = AuditOperationId.NewId(clock.GetUtcNow().AddSeconds(1));

      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "Order.Created",
         category: "Billing",
         severity: AuditSeverity.Notice,
         scopeType: "Tenant",
         scopeId: "Tenant-1",
         actorId: "Actor-1",
         targetId: "Target-1",
         subjectId: "Subject-1",
         message: "Created order",
         payloadJson: """{"sku":"ABC"}""",
         extraJson: """{"env":"prod"}""",
         operationId: opId));

      await Assert.That(await sink.CountAsync(new AuditQuery { ScopeType = "guild" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { ScopeId = "tenant-1" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { ActorId = "actor-1" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { TargetId = "target-1" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { SubjectId = "subject-1" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { Category = "security" })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { OperationId = otherOpId })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { MinSeverity = AuditSeverity.Warning })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { EventCodes = ["order.created"] })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "nonexistent-needle" })).IsEqualTo(0);

      await Assert.That(await sink.CountAsync(new AuditQuery { ScopeType = "tenant" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { Category = "BILLING" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { OperationId = opId })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { EventCodes = ["Order.Created"] })).IsEqualTo(1);
   }

   [Test]
   public async Task QueryMatcherEnforcesInclusiveFromUtcAndToUtcExactTickBoundaries()
   {
      var t0 = new DateTimeOffset(2026, 8, 1, 10, 0, 0, TimeSpan.Zero);
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(TestRecordFactory.Create(t0, eventCode: "boundary"));

      await Assert.That(await sink.CountAsync(new AuditQuery { FromUtc = t0 })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { FromUtc = t0.AddTicks(1) })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { ToUtc = t0 })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { ToUtc = t0.AddTicks(-1) })).IsEqualTo(0);
      await Assert.That(await sink.CountAsync(new AuditQuery { FromUtc = t0, ToUtc = t0 })).IsEqualTo(1);
   }

   [Test]
   public async Task QueryMatcherCursorTakesPrecedenceOverOffsetAndHandlesOutOfRangeAndNegativeOffset()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      for (var i = 0; i < 4; i++)
      {
         await sink.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddSeconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"ev.{i}")));
      }

      var firstPage = await sink.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 1
      });

      var cursorWithHugeOffset = await sink.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Cursor = firstPage.NextCursor,
         Offset = 999,
         Limit = 2
      });

      await Assert.That(cursorWithHugeOffset.Items.Count).IsEqualTo(2);
      await Assert.That(cursorWithHugeOffset.Items[0].EventCode).IsEqualTo("ev.1");
      await Assert.That(cursorWithHugeOffset.Items[1].EventCode).IsEqualTo("ev.2");

      var beyondCount = await sink.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Offset = 4,
         Limit = 10
      });

      await Assert.That(beyondCount.Items.Count).IsEqualTo(0);
      await Assert.That(beyondCount.HasMore).IsFalse();
      await Assert.That(beyondCount.NextCursor).IsNull();

      var negativeOffset = await sink.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Offset = -10,
         Limit = 2
      });

      await Assert.That(negativeOffset.Items.Count).IsEqualTo(2);
      await Assert.That(negativeOffset.Items[0].EventCode).IsEqualTo("ev.0");
   }

   [Test]
   public async Task QueryMatcherSearchTextHandlesNullOptionalFieldsAndMatchesCaseInsensitively()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "Alpha.Code",
         message: null,
         payloadJson: """{"detail":"BetaPayload"}""",
         extraJson: null));

      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(1),
         eventCode: "Gamma.Code",
         message: "DeltaMessage",
         payloadJson: "{}",
         extraJson: """{"note":"EpsilonExtra"}"""));

      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "alpha" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "BETAPAYLOAD" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "deltamessage" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "epsiloneXTRA" })).IsEqualTo(1);
      await Assert.That(await sink.CountAsync(new AuditQuery { SearchText = "   " })).IsEqualTo(2);
   }

   [Test]
   public async Task PagingDefaultsNonPositiveLimitTo50AndHandlesEmptyPage()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      var emptyPage = await sink.QueryPageAsync(new AuditQuery { Limit = 10 });
      await Assert.That(emptyPage.Items.Count).IsEqualTo(0);
      await Assert.That(emptyPage.HasMore).IsFalse();
      await Assert.That(emptyPage.NextCursor).IsNull();

      for (var i = 0; i < 55; i++)
      {
         await sink.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddSeconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"p.{i}")));
      }

      var zeroLimitPage = await sink.QueryPageAsync(new AuditQuery { Limit = 0 });
      var negativeLimitPage = await sink.QueryPageAsync(new AuditQuery { Limit = -5 });

      await Assert.That(zeroLimitPage.Items.Count).IsEqualTo(50);
      await Assert.That(zeroLimitPage.HasMore).IsTrue();
      await Assert.That(zeroLimitPage.NextCursor).IsNotNull();

      await Assert.That(negativeLimitPage.Items.Count).IsEqualTo(50);
      await Assert.That(negativeLimitPage.HasMore).IsTrue();
      await Assert.That(negativeLimitPage.NextCursor).IsNotNull();
   }

   [Test]
   public async Task PagingKeysetCursorBreaksSameTimestampTiesCleanlyAscendingAndDescending()
   {
      var fixedTime = new DateTimeOffset(2026, 9, 1, 0, 0, 0, TimeSpan.Zero);
      var sink = new InMemoryAuditSink();

      for (var i = 0; i < 5; i++)
      {
         await sink.WriteAsync(TestRecordFactory.Create(fixedTime, eventCode: string.Create(CultureInfo.InvariantCulture, $"tie.{i}")));
      }

      var ascVisited = await DrainPagesAsync(sink, AuditSortDirection.Ascending, pageSize: 2);
      var descVisited = await DrainPagesAsync(sink, AuditSortDirection.Descending, pageSize: 2);

      await Assert.That(ascVisited.Count).IsEqualTo(5);
      await Assert.That(ascVisited.Distinct().Count()).IsEqualTo(5);
      await Assert.That(descVisited.Count).IsEqualTo(5);
      await Assert.That(descVisited.SequenceEqual(ascVisited.AsEnumerable().Reverse())).IsTrue();
   }

   [Test]
   public async Task ChainVerifierEmptyScopeReturnsValidZeroCountGenesisAndEmptyHash()
   {
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var result = await sink.VerifyChainAsync(new AuditScopeKey("guild", "empty-scope"));

      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(0);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(result.HeadHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(result.FirstInvalidRecordId).IsNull();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.None);
   }

   [Test]
   public async Task ChainVerifierRejectsEmptyPreviousHashOnFirstRecordWithExactFailureDetails()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var sink = new InMemoryAuditSink(hasher: hasher);
      var scope = new AuditScopeKey("guild", "empty-prev");

      var draft = TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "empty-prev", eventCode: "ev.1");
      var h1 = hasher.ComputeRecordHash(draft, AuditSequenceNumber.First, AuditHash.Genesis);
      var badFirst = draft.WithChainStamp(AuditSequenceNumber.First, AuditHash.Empty, h1);

      await sink.WriteAsync(badFirst);

      var result = await sink.VerifyChainAsync(scope);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.VerifiedCount).IsEqualTo(0);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(result.HeadHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(result.FirstInvalidRecordId).IsEqualTo(badFirst.Id);
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);
      await Assert.That(result.FailureDetail).IsNotNull();
   }

   [Test]
   public async Task ChainVerifierRejectsDuplicateSequenceAndSequenceStartingAtTwoWithExactFailureProperties()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var now = clock.GetUtcNow();
      var sink = new InMemoryAuditSink(hasher: hasher);
      var dupScope = new AuditScopeKey("guild", "dup-seq");

      var d1 = TestRecordFactory.Create(now, scopeType: "guild", scopeId: "dup-seq", eventCode: "dup.1");
      var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
      var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

      var d1b = TestRecordFactory.Create(now.AddSeconds(1), scopeType: "guild", scopeId: "dup-seq", eventCode: "dup.1b");
      var h1b = hasher.ComputeRecordHash(d1b, AuditSequenceNumber.First, AuditHash.Genesis);
      var r1b = d1b.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1b);

      await sink.WriteBatchAsync([r1, r1b]);

      var dupResult = await sink.VerifyChainAsync(dupScope);

      await Assert.That(dupResult.IsValid).IsFalse();
      await Assert.That(dupResult.VerifiedCount).IsEqualTo(1);
      await Assert.That(dupResult.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(dupResult.HeadHash).IsEqualTo(h1);
      await Assert.That(dupResult.FirstInvalidRecordId).IsEqualTo(r1b.Id);
      await Assert.That(dupResult.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);

      var startAtTwoScope = new AuditScopeKey("guild", "start-2");
      var d2 = TestRecordFactory.Create(now, scopeType: "guild", scopeId: "start-2", eventCode: "two.only");
      var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), AuditHash.Genesis);
      var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), AuditHash.Genesis, h2);

      await sink.WriteAsync(r2);

      var startResult = await sink.VerifyChainAsync(startAtTwoScope);

      await Assert.That(startResult.IsValid).IsFalse();
      await Assert.That(startResult.VerifiedCount).IsEqualTo(0);
      await Assert.That(startResult.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(startResult.HeadHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(startResult.FirstInvalidRecordId).IsEqualTo(r2.Id);
      await Assert.That(startResult.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
   }

   [Test]
   public async Task ChainVerifierReportsExactFailurePropertiesAtThirdRecordAndDetectsNonPayloadTampering()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var now = clock.GetUtcNow();
      var scope = new AuditScopeKey("guild", "tamper-fields");

      var d1 = TestRecordFactory.Create(now, scopeType: "guild", scopeId: "tamper-fields", eventCode: "ev.1");
      var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
      var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

      var d2 = TestRecordFactory.Create(now.AddSeconds(1), scopeType: "guild", scopeId: "tamper-fields", eventCode: "ev.2");
      var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
      var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

      var base3 = new AuditRecord
      {
         Id = AuditRecordId.NewId(now.AddSeconds(2)),
         OccurredAtUtc = now.AddSeconds(2),
         EventCode = "ev.3",
         EventVersion = 2,
         Category = "security",
         Severity = AuditSeverity.Warning,
         ScopeType = "guild",
         ScopeId = "tamper-fields",
         ActorId = "actor-orig",
         TargetId = "target-orig",
         SubjectId = "subject-orig",
         Message = "orig-msg",
         PayloadJson = """{"k":1}""",
         ExtraJson = """{"e":1}""",
         TraceId = "trace-orig",
         CorrelationId = "corr-orig",
         ClientIp = "192.0.2.1",
         UserAgent = "UA/1.0"
      };

      var h3 = hasher.ComputeRecordHash(base3, new AuditSequenceNumber(3), h2);

      AuditRecord[] tamperedVariants =
      [
         CloneWithChanges(base3, h2, h3, actorId: "actor-tampered"),
         CloneWithChanges(base3, h2, h3, targetId: "target-tampered"),
         CloneWithChanges(base3, h2, h3, subjectId: "subject-tampered"),
         CloneWithChanges(base3, h2, h3, message: "tampered-msg"),
         CloneWithChanges(base3, h2, h3, extraJson: """{"e":2}"""),
         CloneWithChanges(base3, h2, h3, clientIp: "198.51.100.9"),
         CloneWithChanges(base3, h2, h3, userAgent: "EvilUA/9.0"),
         CloneWithChanges(base3, h2, h3, severity: AuditSeverity.Info),
         CloneWithChanges(base3, h2, h3, eventVersion: 99),
         CloneWithChanges(base3, h2, h3, occurredAtUtc: now.AddSeconds(9))
      ];

      for (var i = 0; i < tamperedVariants.Length; i++)
      {
         var sink = new InMemoryAuditSink(hasher: hasher);
         await sink.WriteBatchAsync([r1, r2, tamperedVariants[i]]);

         var result = await sink.VerifyChainAsync(scope);

         await Assert.That(result.IsValid).IsFalse();
         await Assert.That(result.VerifiedCount).IsEqualTo(2);
         await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(2));
         await Assert.That(result.HeadHash).IsEqualTo(h2);
         await Assert.That(result.FirstInvalidRecordId).IsEqualTo(tamperedVariants[i].Id);
         await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
      }
   }

   [Test]
   public async Task InMemorySinkHandlesMissingCheckpointsClearUnboundedMaxRecordsBatchEvictionAndNullGuards()
   {
      var clock = new DeterministicTimeProvider();
      var missingScope = new AuditScopeKey("guild", "none");

      var unboundedZero = new InMemoryAuditSink(maxRecords: 0);
      var unboundedNegative = new InMemoryAuditSink(maxRecords: -25);

      for (var i = 0; i < 10; i++)
      {
         var rec = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(i), eventCode: string.Create(CultureInfo.InvariantCulture, $"u.{i}"));
         await unboundedZero.WriteAsync(rec);
         await unboundedNegative.WriteAsync(rec);
      }

      await Assert.That(unboundedZero.Count).IsEqualTo(10);
      await Assert.That(unboundedNegative.Count).IsEqualTo(10);

      var missingList = new List<AuditCheckpoint>();

      await foreach (var cp in unboundedZero.GetCheckpointsAsync(missingScope))
      {
         missingList.Add(cp);
      }

      await Assert.That(missingList.Count).IsEqualTo(0);
      await Assert.That(await unboundedZero.GetLatestCheckpointAsync(missingScope)).IsNull();

      var scope = new AuditScopeKey("guild", "g-clear");
      var checkpoint = new AuditCheckpoint(
         AuditCheckpointId.NewId(clock.GetUtcNow()),
         scope,
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         clock.GetUtcNow(),
         "k1",
         AuditCheckpointAlgorithm.HmacSha256,
         "AA==");

      await unboundedZero.SaveCheckpointAsync(checkpoint);
      await Assert.That(await unboundedZero.GetLatestCheckpointAsync(scope)).IsNotNull();

      unboundedZero.Clear();

      await Assert.That(unboundedZero.Count).IsEqualTo(0);
      await Assert.That(await unboundedZero.GetLatestCheckpointAsync(scope)).IsNull();

      var bounded = new InMemoryAuditSink(maxRecords: 3);
      var batch = new List<AuditRecord>(7);

      for (var i = 0; i < 7; i++)
      {
         batch.Add(TestRecordFactory.Create(
            clock.GetUtcNow().AddSeconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"ev.{i}")));
      }

      await bounded.WriteBatchAsync(batch);

      await Assert.That(bounded.Count).IsEqualTo(3);
      await Assert.That(bounded.Snapshot().Select(static r => r.EventCode).SequenceEqual(["ev.4", "ev.5", "ev.6"])).IsTrue();

      var atomicSink = new InMemoryAuditSink();
      await Assert.That(async () => await atomicSink.WriteBatchAsync([batch[0], null!])).Throws<ArgumentNullException>();
      await Assert.That(atomicSink.Count).IsEqualTo(0);

      await Assert.That(async () => await atomicSink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await atomicSink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await atomicSink.CountAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await atomicSink.PurgeExpiredAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await atomicSink.SaveCheckpointAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task InMemorySinkConcurrentWritesReadsPurgesAndCheckpointsRemainConsistent(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(maxRecords: 200);
      var scope = new AuditScopeKey("guild", "conc-mem");
      using var barrier = new CountdownEvent(5);

      var writer1 = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            for (var i = 0; i < 80; i++)
            {
               await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(i), eventCode: "w1", scopeType: "guild", scopeId: "conc-mem"), ct);
            }
         },
         ct);

      var writer2 = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            for (var i = 0; i < 80; i++)
            {
               await sink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(i), eventCode: "w2", scopeType: "guild", scopeId: "conc-mem")], ct);
            }
         },
         ct);

      var reader = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            for (var i = 0; i < 30; i++)
            {
               var page = await sink.QueryPageAsync(new AuditQuery { Limit = 10 }, ct);
               await Assert.That(page.Items.Count).IsLessThanOrEqualTo(10);
            }
         },
         ct);

      var purger = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(1) };

            for (var i = 0; i < 20; i++)
            {
               await sink.PurgeExpiredAsync(policy, clock.GetUtcNow().AddHours(1), ct);
            }
         },
         ct);

      var checkpointer = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            for (var i = 1; i <= 20; i++)
            {
               var cp = new AuditCheckpoint(
                  AuditCheckpointId.NewId(clock.GetUtcNow()),
                  scope,
                  new AuditSequenceNumber(i),
                  AuditHash.Genesis,
                  clock.GetUtcNow(),
                  "k1",
                  AuditCheckpointAlgorithm.HmacSha256,
                  "AA==");

               await sink.SaveCheckpointAsync(cp, ct);
               _ = await sink.GetLatestCheckpointAsync(scope, ct);
            }
         },
         ct);

      await Task.WhenAll(writer1, writer2, reader, purger, checkpointer);

      await Assert.That(sink.Count).IsEqualTo(160);
      var latest = await sink.GetLatestCheckpointAsync(scope, ct);
      await Assert.That(latest!.UpToSequence).IsEqualTo(new AuditSequenceNumber(20));
   }

   private static async Task<List<AuditRecordId>> DrainPagesAsync(
      InMemoryAuditSink sink,
      AuditSortDirection direction,
      int pageSize)
   {
      var ids = new List<AuditRecordId>();
      AuditCursor? cursor = null;

      while (true)
      {
         var page = await sink.QueryPageAsync(new AuditQuery
         {
            SortDirection = direction,
            Cursor = cursor,
            Limit = pageSize
         });

         for (var i = 0; i < page.Items.Count; i++)
         {
            ids.Add(page.Items[i].Id);
         }

         if (!page.HasMore)
         {
            break;
         }

         cursor = page.NextCursor;
      }

      return ids;
   }

   private static AuditRecord CloneWithChanges(
      AuditRecord source,
      AuditHash previousHash,
      AuditHash hash,
      string? actorId = null,
      string? targetId = null,
      string? subjectId = null,
      string? message = null,
      string? extraJson = null,
      string? clientIp = null,
      string? userAgent = null,
      AuditSeverity? severity = null,
      int? eventVersion = null,
      DateTimeOffset? occurredAtUtc = null)
      => new()
      {
         Id = source.Id,
         OccurredAtUtc = occurredAtUtc ?? source.OccurredAtUtc,
         EventCode = source.EventCode,
         EventVersion = eventVersion ?? source.EventVersion,
         Category = source.Category,
         Severity = severity ?? source.Severity,
         ScopeType = source.ScopeType,
         ScopeId = source.ScopeId,
         ActorId = actorId ?? source.ActorId,
         TargetId = targetId ?? source.TargetId,
         SubjectId = subjectId ?? source.SubjectId,
         Message = message ?? source.Message,
         PayloadJson = source.PayloadJson,
         ExtraJson = extraJson ?? source.ExtraJson,
         TraceId = source.TraceId,
         CorrelationId = source.CorrelationId,
         OperationId = source.OperationId,
         ClientIp = clientIp ?? source.ClientIp,
         UserAgent = userAgent ?? source.UserAgent,
         ScopeSequence = new AuditSequenceNumber(3),
         PreviousHash = previousHash,
         Hash = hash
      };
}
