using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Shaping;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests;

public sealed class SinksAuditRegressionTests
{
   [Test]
   [Timeout(10_000)]
   public async Task BufferedAuditSinkFlushAsyncDoesNotDeadlockWhenBlockedWriteCancels(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var entered = inner.EnableWriteGate();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "b.1"), ct);
      await entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "b.2"), ct);

      using var writerCts = new CancellationTokenSource();
      var blockedWrite = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "b.3"), writerCts.Token).AsTask();
      await Assert.That(blockedWrite.IsCompleted).IsFalse();

      var flushTask = sink.FlushAsync(ct).AsTask();
      await writerCts.CancelAsync();
      await Assert.That(async () => await blockedWrite).Throws<OperationCanceledException>();

      inner.ReleaseWriteGate();
      await flushTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
      await Assert.That(sink.PendingCount).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ShardedBufferedAuditSinkFlushAsyncDoesNotDeadlockWhenBlockedWriteCancels(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var entered = inner.EnableWriteGate();

      await using var sink = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "s.1"), ct);
      await entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "s.2"), ct);

      using var writerCts = new CancellationTokenSource();
      var blockedWrite = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "s.3"), writerCts.Token).AsTask();
      await Assert.That(blockedWrite.IsCompleted).IsFalse();

      var flushTask = sink.FlushAsync(ct).AsTask();
      await writerCts.CancelAsync();
      await Assert.That(async () => await blockedWrite).Throws<OperationCanceledException>();

      inner.ReleaseWriteGate();
      await flushTask.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ShardedBufferedAuditSinkSurvivesTransientHasherFailureWithoutKillingWorker(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var store = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var hasher = new ThrowingOnceAuditHasher(Sha256AuditHasher.Instance);
      var errors = new List<(Exception Ex, int Shard)>();

      await using var sink = new ShardedBufferedAuditSink(
         store,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 4,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            AssignHashChainPerShard = true,
            OnFlushError = (ex, shard) => errors.Add((ex, shard))
         },
         hasher);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "fail.hash"), ct);
      await sink.FlushAsync(ct);

      await Assert.That(errors.Count).IsEqualTo(1);
      await Assert.That(store.Count).IsEqualTo(0);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "ok.after"), ct);
      await sink.CompleteAndFlushAsync(ct);

      await Assert.That(store.Count).IsEqualTo(1);
      await Assert.That(store.Snapshot()[0].ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
   }

   [Test]
   [Timeout(10_000)]
   public async Task BufferedAndShardedSinksAcceptMaxValueFlushInterval(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner1 = new InMemoryAuditSink();
      var inner2 = new InMemoryAuditSink();

      await using var buffered = new BufferedAuditSink(
         inner1,
         new BufferedAuditSinkOptions
         {
            MaxBatchSize = 10,
            FlushInterval = TimeSpan.MaxValue
         });

      await using var sharded = new ShardedBufferedAuditSink(
         inner2,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            MaxBatchSize = 10,
            FlushInterval = TimeSpan.MaxValue
         });

      await buffered.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "max.1"), ct);
      await buffered.FlushAsync(ct);

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "max.2"), ct);
      await sharded.FlushAsync(ct);

      await Assert.That(inner1.Count).IsEqualTo(1);
      await Assert.That(inner2.Count).IsEqualTo(1);
   }

   [Test]
   public async Task FileAuditSinkVerifyChainDetectsUndefinedSeverityTamperingAndTruncatedTail()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-sev-tamper-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var hasher = Sha256AuditHasher.Instance;
         var scope = new AuditScopeKey("guild", "g-tamper");
         string segment;

         await using (var sink = new FileAuditSink(tempDir, hasher: hasher))
         {
            var r1 = TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-tamper", eventCode: "ev.1", severity: AuditSeverity.Info);
            var h1 = hasher.ComputeRecordHash(r1, AuditSequenceNumber.First, AuditHash.Genesis);
            await sink.WriteAsync(r1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1));
            await sink.FlushAsync();
            segment = sink.GetLogFiles()[0];
         }

         var original = await File.ReadAllTextAsync(segment);
         await File.WriteAllTextAsync(segment, original.Replace("\"sev\":1", "\"sev\":250", StringComparison.Ordinal));

         await using (var verifier = new FileAuditSink(tempDir, hasher: hasher))
         {
            var result = await verifier.VerifyChainAsync(scope);
            await Assert.That(result.IsValid).IsFalse();
            await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
         }

         await File.WriteAllTextAsync(segment, original + "{\"code\":\"corrupt\",\"h\":\"not-hex\"}\n");

         await using (var verifier2 = new FileAuditSink(tempDir, hasher: hasher))
         {
            var result = await verifier2.VerifyChainAsync(scope);
            await Assert.That(result.IsValid).IsFalse();
            await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
         }
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task BurstDeduplicatingSinkDoesNotCollideNullAndEmptyAdjacentFieldsAndRecoversOnFailure()
   {
      var clock = new DeterministicTimeProvider();
      var shouldFail = true;
      var store = new InMemoryAuditSink();
      var flaky = new DelegateAuditSink(
         (record, ct) =>
         {
            if (shouldFail)
            {
               throw new IOException("Transient failure.");
            }

            return store.WriteAsync(record, ct);
         },
         (records, ct) =>
         {
            if (shouldFail)
            {
               throw new IOException("Transient batch failure.");
            }

            return store.WriteBatchAsync(records, ct);
         });

      await using var burst = new BurstDeduplicatingAuditSink(
         flaky,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(10),
            TimeProvider = clock
         });

      var first = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "burst.ev", actorId: "", targetId: null);
      await Assert.That(async () => await burst.WriteAsync(first)).Throws<IOException>();

      shouldFail = false;

      var retryFirst = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "burst.ev", actorId: "", targetId: null);
      var distinctSecond = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "burst.ev", actorId: null, targetId: "");

      await burst.WriteAsync(retryFirst);
      await burst.WriteAsync(distinctSecond);

      await Assert.That(store.Count).IsEqualTo(2);
      await Assert.That(burst.TotalCoalesced).IsEqualTo(0);

      await burst.WriteAsync(retryFirst);
      await Assert.That(burst.TotalCoalesced).IsEqualTo(1);

      shouldFail = true;
      await Assert.That(async () => await burst.FlushSummariesAsync()).Throws<IOException>();

      shouldFail = false;
      var flushed = await burst.FlushSummariesAsync();
      await Assert.That(flushed).IsEqualTo(1);
      await Assert.That(store.Count).IsEqualTo(3);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ResilientAuditSinkValidatesNullBatchElementsGatesHalfOpenProbeAndQuarantinesCorruptWal(CancellationToken ct)
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-resilient-reg-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var primary = new ScriptedAuditSink();
         var errors = new List<Exception>();

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               CircuitBreakerOpenDuration = TimeSpan.FromSeconds(10),
               FallbackWalDirectory = tempDir,
               TimeProvider = clock,
               OnError = (_, ex) => errors.Add(ex)
            });

         await Assert.That(async () => await sink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow()), null!], ct))
            .Throws<ArgumentNullException>();

         await Assert.That(sink.IsCircuitOpen).IsFalse();

         primary.FailNextWrites(1);
         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "trip.breaker"), ct);
         await Assert.That(sink.IsCircuitOpen).IsTrue();

         clock.Advance(TimeSpan.FromSeconds(11));

         var probeEntered = primary.EnableWriteGate();
         var probeTask = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "half.open.probe"), ct).AsTask();
         await probeEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "spilled.while.probing"), ct);

         primary.ReleaseWriteGate();
         await probeTask;

         var walFiles = Directory.GetFiles(tempDir, "wal-fallback-*.ndjson");
         await Assert.That(walFiles.Length).IsGreaterThanOrEqualTo(1);

         await using (var fs = new FileStream(walFiles[0], FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
         {
            await fs.WriteAsync("{corrupt-wal-line\n"u8.ToArray(), ct);
            await fs.FlushAsync(ct);
         }

         var replayed = await sink.ReplayFallbackAsync(ct);
         await Assert.That(replayed).IsEqualTo(2);
         await Assert.That(Directory.GetFiles(tempDir, "*.corrupt").Length).IsEqualTo(1);
         await Assert.That(errors.Any(static e => e is InvalidDataException)).IsTrue();
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }
}
