using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Shaping;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Shaping;

public sealed class BurstDeduplicatingAuditSinkTests
{
   [Test]
   [Timeout(10_000)]
   public async Task PipelineBeforeShardedBufferedSinkWithPerShardHashChainingProducesValidChain(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var store = new InMemoryAuditSink(hasher: hasher);
      var scope = new AuditScopeKey("guild", "burst-chain");

      await using var sharded = new ShardedBufferedAuditSink(
         store,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 2,
            MaxBatchSize = 8,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            AssignHashChainPerShard = true
         },
         hasher);

      await using var burst = new BurstDeduplicatingAuditSink(
         sharded,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(5),
            BypassMinSeverity = AuditSeverity.Warning,
            TimeProvider = clock
         });

      var noisy = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "cache.miss", scopeType: "guild", scopeId: "burst-chain", message: "Cache miss");

      await burst.WriteAsync(noisy, ct);
      clock.Advance(TimeSpan.FromSeconds(1));
      await burst.WriteAsync(noisy, ct);
      clock.Advance(TimeSpan.FromSeconds(1));
      await burst.WriteAsync(noisy, ct);

      clock.Advance(TimeSpan.FromSeconds(5));
      await burst.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "cache.miss", scopeType: "guild", scopeId: "burst-chain", message: "Cache miss"), ct);

      await burst.FlushAsync(ct);
      await sharded.CompleteAndFlushAsync(ct);

      var verification = await store.VerifyChainAsync(scope, ct);

      await Assert.That(store.Count).IsEqualTo(3);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
   }

   [Test]
   public async Task CustomKeySelectorGroupsDistinctRecordsIntoSingleCoalescedBucket()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(10),
            KeySelector = static r => r.Category,
            TimeProvider = clock
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.a", category: "shared-cat", actorId: "u-1"));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.b", category: "shared-cat", actorId: "u-2"));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.c", category: "shared-cat", actorId: "u-3"));

      await Assert.That(inner.Count).IsEqualTo(1);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(2);

      var flushed = await sink.FlushSummariesAsync(flushAll: true);

      await Assert.That(flushed).IsEqualTo(1);
      await Assert.That(inner.Count).IsEqualTo(2);
      await Assert.That(inner.Snapshot()[1].EventCode).IsEqualTo("ev.a");
   }

   [Test]
   public async Task WriteBatchAsyncThroughInterfaceCoalescesRepeatsAndBypassesHighSeverity()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(10),
            BypassMinSeverity = AuditSeverity.Warning,
            TimeProvider = clock
         });

      IAuditSink asInterface = sink;
      var low = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "batch.low", severity: AuditSeverity.Info);
      var warn = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "batch.warn", severity: AuditSeverity.Warning);

      await asInterface.WriteBatchAsync([low, low, warn, low, warn]);

      await Assert.That(inner.Count).IsEqualTo(3);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(2);

      var flushed = await sink.FlushSummariesAsync(flushAll: true);

      await Assert.That(flushed).IsEqualTo(1);
      await Assert.That(inner.Count).IsEqualTo(4);
   }

   [Test]
   public async Task FlushSummariesAsyncWithFlushAllFalseFlushesExpiredAndRetainsActiveBuckets()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(5),
            TimeProvider = clock
         });

      var early = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "early.burst");
      await sink.WriteAsync(early);
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(early);

      clock.Advance(TimeSpan.FromSeconds(3));
      var recent = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "recent.burst");
      await sink.WriteAsync(recent);
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(recent);

      var expiredCount = await sink.FlushSummariesAsync(flushAll: false);

      await Assert.That(expiredCount).IsEqualTo(1);
      await Assert.That(inner.Count).IsEqualTo(3);
      await Assert.That(inner.Snapshot()[2].EventCode).IsEqualTo("early.burst");

      await sink.WriteAsync(recent);
      await Assert.That(inner.Count).IsEqualTo(3);

      clock.Advance(TimeSpan.FromSeconds(5));
      var remainingCount = await sink.FlushSummariesAsync(flushAll: false);

      await Assert.That(remainingCount).IsEqualTo(1);
      await Assert.That(inner.Count).IsEqualTo(4);
      await Assert.That(inner.Snapshot()[3].ExtraJson!).Contains("\"coalescedCount\":2");
   }

   [Test]
   public async Task WindowExpirationWithZeroSuppressedCountEmitsNoSummary()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(5),
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "single.occurrence");

      await sink.WriteAsync(record);
      clock.Advance(TimeSpan.FromSeconds(6));
      await sink.WriteAsync(record);

      await Assert.That(inner.Count).IsEqualTo(2);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(6));
      var flushed = await sink.FlushSummariesAsync(flushAll: false);

      await Assert.That(flushed).IsEqualTo(0);
      await Assert.That(inner.Count).IsEqualTo(2);
   }

   [Test]
   public async Task MaxTrackedKeysSaturationPrunesExpiredSummariesAndHandlesUnexpiredOverflow()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(5),
            MaxTrackedKeys = 2,
            TimeProvider = clock
         });

      var k1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "k.1");
      var k2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "k.2");
      var k3 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "k.3");

      await sink.WriteAsync(k1);
      await sink.WriteAsync(k1);
      await sink.WriteAsync(k2);
      await sink.WriteAsync(k2);

      await sink.WriteAsync(k3);
      await sink.WriteAsync(k3);

      await Assert.That(inner.Count).IsEqualTo(4);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(2);

      clock.Advance(TimeSpan.FromSeconds(6));

      var k4 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "k.4");
      await sink.WriteAsync(k4);

      await Assert.That(inner.Count).IsEqualTo(7);

      await sink.WriteAsync(k4);
      await Assert.That(inner.Count).IsEqualTo(7);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(3);
   }

   [Test]
   public async Task DisposeAsyncFlushesPendingSummariesAndSecondDisposeIsIdempotent()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "dispose.flush");
      await sink.WriteAsync(record);
      await sink.WriteAsync(record);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);

      await sink.DisposeAsync();
      await sink.DisposeAsync();

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
      await Assert.That(inner.FlushCount).IsEqualTo(1);
   }

   [Test]
   public async Task WriteAsyncThrowsObjectDisposedExceptionAfterDisposeAsync()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      await sink.DisposeAsync();

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "after.dispose");

      await Assert.That(async () => await sink.WriteAsync(record))
         .Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task DefaultKeyDiscriminatesAllIdentityFieldsAndNullVersusEmptyStrings()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var t0 = clock.GetUtcNow();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            BypassMinSeverity = AuditSeverity.Security,
            TimeProvider = clock
         });

      AuditRecord[] distinctRecords =
      [
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catB", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Notice, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "tenant", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-2", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-2", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-2", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-2", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: "a-1", targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":2}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: null, targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}"""),
         TestRecordFactory.Create(t0, eventCode: "base", category: "catA", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1", actorId: string.Empty, targetId: "t-1", subjectId: "s-1", payloadJson: """{"v":1}""")
      ];

      for (var i = 0; i < distinctRecords.Length; i++)
      {
         await sink.WriteAsync(distinctRecords[i]);
      }

      await Assert.That(inner.Count).IsEqualTo(distinctRecords.Length);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(0);
   }

   [Test]
   public async Task DefaultKeyHandlesStringsExceeding128BytesViaHeapPath()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var longActorA = new string('A', 200) + "-1";
      var longActorB = new string('A', 200) + "-2";

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var rA1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "long.key", actorId: longActorA);
      var rA2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "long.key", actorId: longActorA);
      var rB = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "long.key", actorId: longActorB);

      await sink.WriteAsync(rA1);
      await sink.WriteAsync(rA2);
      await sink.WriteAsync(rB);

      await Assert.That(inner.Count).IsEqualTo(2);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(1);
   }

   [Test]
   public async Task SummaryUsesEventCodeWhenMessageIsNullAndHandlesEmptyValidAndMalformedExtraJson()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var noMessageNoExtra = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "fallback.code", message: null, extraJson: null);
      var multiValueExtra = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "multi.extra", message: "Multi", extraJson: "{}{}");
      var brokenExtra = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "broken.extra", message: "Broken", extraJson: "{broken");

      await sink.WriteAsync(noMessageNoExtra);
      await sink.WriteAsync(noMessageNoExtra);
      await sink.WriteAsync(multiValueExtra);
      await sink.WriteAsync(multiValueExtra);
      await sink.WriteAsync(brokenExtra);
      await sink.WriteAsync(brokenExtra);

      var flushed = await sink.FlushSummariesAsync(flushAll: true);
      await Assert.That(flushed).IsEqualTo(3);

      var summaries = inner.Snapshot().Skip(3).ToArray();
      var noExtraSummary = summaries.Single(static r => r.EventCode == "fallback.code");
      var multiSummary = summaries.Single(static r => r.EventCode == "multi.extra");
      var brokenSummary = summaries.Single(static r => r.EventCode == "broken.extra");

      await Assert.That(noExtraSummary.Message!).StartsWith("fallback.code [repeated 1 more time(s)");

      using var noExtraDoc = JsonDocument.Parse(noExtraSummary.ExtraJson!);
      await Assert.That(noExtraDoc.RootElement.TryGetProperty("originalExtra", out _)).IsFalse();
      await Assert.That(noExtraDoc.RootElement.TryGetProperty("originalExtraRaw", out _)).IsFalse();

      using var multiDoc = JsonDocument.Parse(multiSummary.ExtraJson!);
      await Assert.That(multiDoc.RootElement.GetProperty("originalExtraRaw").GetString()).IsEqualTo("{}{}");

      using var brokenDoc = JsonDocument.Parse(brokenSummary.ExtraJson!);
      await Assert.That(brokenDoc.RootElement.GetProperty("originalExtraRaw").GetString()).IsEqualTo("{broken");
   }

   [Test]
   public async Task SummaryPreservesAllSourceMetadataFields()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var startUtc = clock.GetUtcNow();
      var opId = AuditOperationId.NewId(startUtc);

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var source = new AuditRecord
      {
         Id = AuditRecordId.NewId(startUtc),
         OccurredAtUtc = startUtc,
         EventCode = "meta.burst",
         EventVersion = 3,
         Category = "ops",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-5",
         ActorId = "a-1",
         TargetId = "tgt-2",
         SubjectId = "sub-3",
         Message = "Meta msg",
         PayloadJson = """{"k":"v"}""",
         ExtraJson = """{"tag":"x"}""",
         TraceId = "trace-1",
         CorrelationId = "corr-2",
         OperationId = opId,
         ClientIp = "10.0.0.1",
         UserAgent = "UA/1"
      };

      await sink.WriteAsync(source);
      clock.Advance(TimeSpan.FromSeconds(2));
      await sink.WriteAsync(source);
      await sink.FlushSummariesAsync(flushAll: true);

      var summary = inner.Snapshot()[1];

      await Assert.That(summary.EventVersion).IsEqualTo(3);
      await Assert.That(summary.Category).IsEqualTo("ops");
      await Assert.That(summary.Severity).IsEqualTo(AuditSeverity.Info);
      await Assert.That(summary.ScopeType).IsEqualTo("tenant");
      await Assert.That(summary.ScopeId).IsEqualTo("t-5");
      await Assert.That(summary.ActorId).IsEqualTo("a-1");
      await Assert.That(summary.TargetId).IsEqualTo("tgt-2");
      await Assert.That(summary.SubjectId).IsEqualTo("sub-3");
      await Assert.That(summary.PayloadJson).IsEqualTo("""{"k":"v"}""");
      await Assert.That(summary.TraceId).IsEqualTo("trace-1");
      await Assert.That(summary.CorrelationId).IsEqualTo("corr-2");
      await Assert.That(summary.OperationId).IsEqualTo(opId);
      await Assert.That(summary.ClientIp).IsEqualTo("10.0.0.1");
      await Assert.That(summary.UserAgent).IsEqualTo("UA/1");
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentWriteAsyncAndFlushSummariesAsyncRemainThreadSafe(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      const int writerCount = 6;
      const int writesPerWriter = 40;
      using var barrier = new CountdownEvent(writerCount + 1);

      var tasks = new Task[writerCount + 1];

      for (var w = 0; w < writerCount; w++)
      {
         var workerId = w;
         tasks[w] = Task.Run(
            async () =>
            {
               barrier.Signal();
               barrier.Wait(ct);

               for (var i = 0; i < writesPerWriter; i++)
               {
                  var keyIndex = (workerId + i) % 4;
                  var rec = TestRecordFactory.Create(
                     clock.GetUtcNow(),
                     eventCode: string.Create(CultureInfo.InvariantCulture, $"burst.conc.{keyIndex}"));

                  await sink.WriteAsync(rec, ct).ConfigureAwait(false);
               }
            },
            ct);
      }

      tasks[writerCount] = Task.Run(
         async () =>
         {
            barrier.Signal();
            barrier.Wait(ct);

            for (var i = 0; i < 10; i++)
            {
               await sink.FlushSummariesAsync(flushAll: true, ct).ConfigureAwait(false);
            }
         },
         ct);

      await Task.WhenAll(tasks);
      await sink.FlushAsync(ct);

      var snapshot = inner.Snapshot();
      var totalAccounted = snapshot.Count(static r => r.ExtraJson is null) + sink.TotalCoalesced;

      await Assert.That(totalAccounted).IsEqualTo(writerCount * writesPerWriter);
   }

   [Test]
   public async Task FlushAsyncWorksWithNonFlushableInnerSinkAndNullGuardsThrow()
   {
      await Assert.That(() => new BurstDeduplicatingAuditSink(null!)).Throws<ArgumentNullException>();

      var inner = new NonFlushableAuditSink();
      await using var sink = new BurstDeduplicatingAuditSink(inner);

      await Assert.That(async () => await sink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await sink.FlushAsync();
      await Assert.That(inner.Count).IsEqualTo(0);
   }
}
