using System.Globalization;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Buffering;

public sealed class ShardedBufferedAuditSinkTests
{
   [Test]
   [Timeout(10_000)]
   public async Task StagedHashChainRollbackOnInitialAndMidStreamFlushFailureProducesZeroSequenceGap(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var store = new InMemoryAuditSink(hasher: hasher);
      var scope = new AuditScopeKey("guild", "rollback-1");
      var batchCallCount = 0;
      var failBatchNumbers = new HashSet<int> { 1, 3 };
      var errorShards = new List<int>();

      var flakyInner = new DelegateAuditSink(
         (record, token) => store.WriteAsync(record, token),
         (records, token) =>
         {
            var call = Interlocked.Increment(ref batchCallCount);

            if (failBatchNumbers.Contains(call))
            {
               throw new IOException("Simulated batch write failure.");
            }

            return store.WriteBatchAsync(records, token);
         });

      await using var sharded = new ShardedBufferedAuditSink(
         flakyInner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 32,
            MaxBatchSize = 2,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            AssignHashChainPerShard = true,
            OnFlushError = (_, shardIdx) => errorShards.Add(shardIdx)
         },
         hasher);

      await sharded.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "rollback-1", eventCode: "drop.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: "guild", scopeId: "rollback-1", eventCode: "drop.2")
      ], ct);
      await sharded.FlushAsync(ct);

      await Assert.That(store.Count).IsEqualTo(0);
      await Assert.That(errorShards.SequenceEqual([0])).IsTrue();

      await sharded.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "rollback-1", eventCode: "ok.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), scopeType: "guild", scopeId: "rollback-1", eventCode: "ok.2")
      ], ct);
      await sharded.FlushAsync(ct);

      await Assert.That(store.Count).IsEqualTo(2);

      await sharded.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(4), scopeType: "guild", scopeId: "rollback-1", eventCode: "drop.3"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(5), scopeType: "guild", scopeId: "rollback-1", eventCode: "drop.4")
      ], ct);
      await sharded.FlushAsync(ct);

      await Assert.That(store.Count).IsEqualTo(2);
      await Assert.That(errorShards.SequenceEqual([0, 0])).IsTrue();

      await sharded.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(6), scopeType: "guild", scopeId: "rollback-1", eventCode: "ok.3"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(7), scopeType: "guild", scopeId: "rollback-1", eventCode: "ok.4")
      ], ct);
      await sharded.CompleteAndFlushAsync(ct);

      var snapshot = store.Snapshot();
      var verification = await store.VerifyChainAsync(scope, ct);

      await Assert.That(snapshot.Count).IsEqualTo(4);
      await Assert.That(snapshot.Select(static r => r.ScopeSequence.Value).SequenceEqual([1L, 2L, 3L, 4L])).IsTrue();
      await Assert.That(snapshot[0].PreviousHash).IsEqualTo(AuditHash.Genesis);
      await Assert.That(snapshot[2].PreviousHash).IsEqualTo(snapshot[1].Hash);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(4);
   }

   [Test]
   [Timeout(10_000)]
   public async Task PreHashedChainContinuationAdvancesHeadAndIgnoresLowerOutOfOrderAndZeroSequence(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var inner = new ScriptedAuditSink();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            AssignHashChainPerShard = true
         },
         hasher);

      var hash5 = AuditHash.Parse(new string('5', 64), CultureInfo.InvariantCulture);
      var hash3 = AuditHash.Parse(new string('3', 64), CultureInfo.InvariantCulture);
      var hash0 = AuditHash.Parse(new string('0', 64), CultureInfo.InvariantCulture);

      var preHashed5 = TestRecordFactory.Create(
         clock.GetUtcNow(),
         scopeType: "guild",
         scopeId: "cont-1",
         eventCode: "pre.5",
         scopeSequence: new AuditSequenceNumber(5),
         previousHash: AuditHash.Genesis,
         hash: hash5);

      var preHashed3 = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(1),
         scopeType: "guild",
         scopeId: "cont-1",
         eventCode: "pre.3",
         scopeSequence: new AuditSequenceNumber(3),
         previousHash: AuditHash.Genesis,
         hash: hash3);

      var unhashedAfter5 = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(2),
         scopeType: "guild",
         scopeId: "cont-1",
         eventCode: "auto.6");

      var preHashedZero = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(3),
         scopeType: "guild",
         scopeId: "zero-seq",
         eventCode: "pre.0",
         scopeSequence: AuditSequenceNumber.Genesis,
         previousHash: AuditHash.Empty,
         hash: hash0);

      var unhashedAfterZero = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(4),
         scopeType: "guild",
         scopeId: "zero-seq",
         eventCode: "auto.1");

      await sharded.WriteBatchAsync([preHashed5, preHashed3, unhashedAfter5], ct);
      await sharded.WriteBatchAsync([preHashedZero, unhashedAfterZero], ct);
      await sharded.CompleteAndFlushAsync(ct);

      var records = inner.Snapshot();
      var auto6 = records.Single(static r => r.EventCode == "auto.6");
      var auto1 = records.Single(static r => r.EventCode == "auto.1");

      await Assert.That(auto6.ScopeSequence).IsEqualTo(new AuditSequenceNumber(6));
      await Assert.That(auto6.PreviousHash).IsEqualTo(hash5);
      await Assert.That(hasher.VerifyRecordHash(auto6)).IsTrue();

      await Assert.That(auto1.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(auto1.PreviousHash).IsEqualTo(AuditHash.Genesis);
      await Assert.That(hasher.VerifyRecordHash(auto1)).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task OverflowPoliciesDropOldestDropNewestDropWriteAndWaitBehaveDeterministically(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();

      var oldestCodes = await RunSingleShardOverflowScenarioAsync(AuditOverflowPolicy.DropOldest, clock, ct);
      var newestCodes = await RunSingleShardOverflowScenarioAsync(AuditOverflowPolicy.DropNewest, clock, ct);
      var writeCodes = await RunSingleShardOverflowScenarioAsync(AuditOverflowPolicy.DropWrite, clock, ct);

      await Assert.That(oldestCodes.Codes.SequenceEqual(["o.1", "o.3", "o.4"])).IsTrue();
      await Assert.That(oldestCodes.Dropped).IsEqualTo(1);

      await Assert.That(newestCodes.Codes.SequenceEqual(["o.1", "o.2", "o.4"])).IsTrue();
      await Assert.That(newestCodes.Dropped).IsEqualTo(1);

      await Assert.That(writeCodes.Codes.SequenceEqual(["o.1", "o.2", "o.3"])).IsTrue();
      await Assert.That(writeCodes.Dropped).IsEqualTo(1);

      var waitInner = new ScriptedAuditSink();
      var waitEntered = waitInner.EnableWriteGate();

      await using var waitSink = new ShardedBufferedAuditSink(
         waitInner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await waitSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sw.1"), ct);
      await waitEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await waitSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "sw.2"), ct);

      var blocked = waitSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "sw.3"), ct).AsTask();
      await Assert.That(blocked.IsCompleted).IsFalse();

      waitInner.ReleaseWriteGate();
      await blocked.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await waitSink.CompleteAndFlushAsync(ct);

      await Assert.That(waitSink.DroppedCount).IsEqualTo(0);
      await Assert.That(waitInner.Snapshot().Select(static r => r.EventCode).SequenceEqual(["sw.1", "sw.2", "sw.3"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task SingleShardSaturationDoesNotStallOrDropHealthySiblingShard(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var shard0Sink = new ScriptedAuditSink();
      var shard0Entered = shard0Sink.EnableWriteGate();
      var shard1Records = new List<AuditRecord>();
      var shard1Lock = new Lock();
      var shard1AllDelivered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      const int shard1Expected = 10;

      var shard1Sink = new DelegateAuditSink(
         (record, _) =>
         {
            using (shard1Lock.EnterScope())
            {
               shard1Records.Add(record);

               if (shard1Records.Count >= shard1Expected)
               {
                  shard1AllDelivered.TrySetResult();
               }
            }

            return ValueTask.CompletedTask;
         },
         (records, _) =>
         {
            using (shard1Lock.EnterScope())
            {
               shard1Records.AddRange(records);

               if (shard1Records.Count >= shard1Expected)
               {
                  shard1AllDelivered.TrySetResult();
               }
            }

            return ValueTask.CompletedTask;
         });

      await using var sharded = new ShardedBufferedAuditSink(
         idx => idx == 0 ? shard0Sink : shard1Sink,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 2,
            BoundedCapacityPerShard = shard1Expected,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.DropWrite
         });

      try
      {
         var scope0 = FindScopeForShard(sharded, 0);
         var scope1 = FindScopeForShard(sharded, 1);

         await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: scope0.ScopeType, scopeId: scope0.ScopeId, eventCode: "s0.in-flight"), ct);
         await shard0Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);

         for (var i = 0; i < shard1Expected; i++)
         {
            await sharded.WriteAsync(TestRecordFactory.Create(
               clock.GetUtcNow().AddMilliseconds(i),
               scopeType: scope0.ScopeType,
               scopeId: scope0.ScopeId,
               eventCode: string.Create(CultureInfo.InvariantCulture, $"s0.queued.{i}")), ct);
         }

         await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: scope0.ScopeType, scopeId: scope0.ScopeId, eventCode: "s0.dropped.1"), ct);
         await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: scope0.ScopeType, scopeId: scope0.ScopeId, eventCode: "s0.dropped.2"), ct);

         for (var i = 0; i < shard1Expected; i++)
         {
            await sharded.WriteAsync(TestRecordFactory.Create(
               clock.GetUtcNow().AddMilliseconds(i),
               scopeType: scope1.ScopeType,
               scopeId: scope1.ScopeId,
               eventCode: string.Create(CultureInfo.InvariantCulture, $"s1.{i}")), ct);
         }

         await shard1AllDelivered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

         await Assert.That(shard1Records.Count).IsEqualTo(shard1Expected);
         await Assert.That(shard0Sink.Snapshot().Count).IsEqualTo(0);
         await Assert.That(sharded.DroppedCount).IsEqualTo(2);

         shard0Sink.ReleaseWriteGate();
         await sharded.CompleteAndFlushAsync(ct);

         await Assert.That(shard0Sink.Snapshot().Count).IsEqualTo(shard1Expected + 1);
         await Assert.That(sharded.DroppedCount).IsEqualTo(2);
      }
      finally
      {
         shard0Sink.ReleaseWriteGate();
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task PerShardSinkFactoryRoutesDeterministicallyIsolatesErrorsAndFlushesAllSinks(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var shardSinks = new ScriptedAuditSink[4];

      for (var i = 0; i < shardSinks.Length; i++)
      {
         shardSinks[i] = new ScriptedAuditSink();
      }

      var errorReports = new List<(Exception Ex, int ShardIndex)>();
      var errorLock = new Lock();

      await using var sharded = new ShardedBufferedAuditSink(
         idx => shardSinks[idx],
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OnFlushError = (ex, shardIdx) =>
            {
               using (errorLock.EnterScope())
               {
                  errorReports.Add((ex, shardIdx));
               }
            }
         });

      shardSinks[2].FailNextWrites(1);

      var scopePerShard = new AuditScopeKey[4];

      for (var s = 0; s < 4; s++)
      {
         scopePerShard[s] = FindScopeForShard(sharded, s);
         await sharded.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddSeconds(s),
            scopeType: scopePerShard[s].ScopeType,
            scopeId: scopePerShard[s].ScopeId,
            eventCode: string.Create(CultureInfo.InvariantCulture, $"shard.{s}.first")), ct);
      }

      await sharded.FlushAsync(ct);

      await Assert.That(errorReports.Count).IsEqualTo(1);
      await Assert.That(errorReports[0].ShardIndex).IsEqualTo(2);
      await Assert.That(shardSinks[0].Snapshot().Count).IsEqualTo(1);
      await Assert.That(shardSinks[1].Snapshot().Count).IsEqualTo(1);
      await Assert.That(shardSinks[2].Snapshot().Count).IsEqualTo(0);
      await Assert.That(shardSinks[3].Snapshot().Count).IsEqualTo(1);

      for (var s = 0; s < 4; s++)
      {
         await Assert.That(shardSinks[s].FlushCount).IsGreaterThanOrEqualTo(1);
      }

      await sharded.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(10),
         scopeType: scopePerShard[2].ScopeType,
         scopeId: scopePerShard[2].ScopeId,
         eventCode: "shard.2.recovered"), ct);

      await sharded.CompleteAndFlushAsync(ct);

      await Assert.That(shardSinks[2].Snapshot().Count).IsEqualTo(1);
      await Assert.That(shardSinks[2].Snapshot()[0].EventCode).IsEqualTo("shard.2.recovered");
   }

   [Test]
   [Timeout(10_000)]
   public async Task BatchSizesNeverExceedMaxBatchSizeDuringStreamingAndShutdownDrain(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 64,
            MaxBatchSize = 3,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      for (var i = 0; i < 3; i++)
      {
         await sharded.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddMilliseconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"sb.{i}")), ct);
      }

      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      for (var i = 3; i < 14; i++)
      {
         await sharded.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddMilliseconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"sb.{i}")), ct);
      }

      var drainTask = sharded.CompleteAndFlushAsync(ct);
      inner.ReleaseWriteGate();
      await drainTask;

      var batchSizes = inner.BatchSizesSnapshot();

      await Assert.That(inner.Snapshot().Count).IsEqualTo(14);
      await Assert.That(batchSizes.Sum()).IsEqualTo(14);
      await Assert.That(batchSizes.All(static s => s is >= 1 and <= 3)).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task MultiThreadedProducersPreservePerScopeOrderingAndValidChainsAcrossManyScopes(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var store = new InMemoryAuditSink(hasher: hasher);

      await using var sharded = new ShardedBufferedAuditSink(
         store,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            BoundedCapacityPerShard = 32,
            MaxBatchSize = 8,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait,
            AssignHashChainPerShard = true
         },
         hasher);

      const int scopeCount = 12;
      const int recordsPerScope = 25;
      using var startBarrier = new CountdownEvent(scopeCount);

      var tasks = new Task[scopeCount];

      for (var s = 0; s < scopeCount; s++)
      {
         var scopeIndex = s;
         var scopeId = string.Create(CultureInfo.InvariantCulture, $"scope-{scopeIndex}");
         tasks[s] = Task.Run(
            async () =>
            {
               startBarrier.Signal();
               startBarrier.Wait(ct);

               for (var i = 1; i <= recordsPerScope; i++)
               {
                  var rec = TestRecordFactory.Create(
                     clock.GetUtcNow().AddMilliseconds((scopeIndex * 1000) + i),
                     scopeType: "guild",
                     scopeId: scopeId,
                     eventCode: string.Create(CultureInfo.InvariantCulture, $"ev.{scopeIndex}.{i:D3}"));

                  await sharded.WriteAsync(rec, ct).ConfigureAwait(false);
               }
            },
            ct);
      }

      await Task.WhenAll(tasks);
      await sharded.CompleteAndFlushAsync(ct);

      await Assert.That(sharded.DroppedCount).IsEqualTo(0);
      await Assert.That(store.Count).IsEqualTo(scopeCount * recordsPerScope);

      for (var s = 0; s < scopeCount; s++)
      {
         var scopeId = string.Create(CultureInfo.InvariantCulture, $"scope-{s}");
         var scope = new AuditScopeKey("guild", scopeId);
         var verification = await store.VerifyChainAsync(scope, ct);

         await Assert.That(verification.IsValid).IsTrue();
         await Assert.That(verification.VerifiedCount).IsEqualTo(recordsPerScope);

         var scopeRecords = store.Snapshot()
            .Where(r => r.ScopeKey.Equals(scope))
            .OrderBy(static r => r.ScopeSequence.Value)
            .ToArray();

         for (var i = 0; i < recordsPerScope; i++)
         {
            var expectedCode = string.Create(CultureInfo.InvariantCulture, $"ev.{s}.{i + 1:D3}");
            await Assert.That(scopeRecords[i].EventCode).IsEqualTo(expectedCode);
         }
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task FlushAsyncCancellationAndConcurrentFlushCallersWorkCleanly(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var entered = inner.EnableWriteGate();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 2,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "cf.1"), ct);
      await entered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      using var cancelCts = new CancellationTokenSource();
      var cancelledFlush = sharded.FlushAsync(cancelCts.Token).AsTask();
      await cancelCts.CancelAsync();

      await Assert.That(async () => await cancelledFlush).Throws<OperationCanceledException>();

      var flushA = sharded.FlushAsync(ct).AsTask();
      var flushB = sharded.FlushAsync(ct).AsTask();

      inner.ReleaseWriteGate();
      await Task.WhenAll(flushA, flushB);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task FlushAsyncFlushesSharedInnerSinkOnlyOnceAcrossAllShards(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "flush.once"), ct);
      await sharded.FlushAsync(ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);
      await Assert.That(inner.FlushCount).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task DisposeAsyncRacingWithBlockedWaitWriterFailsBlockedWriterAndDrainsQueued(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var entered = inner.EnableWriteGate();

      var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sd.1"), ct);
      await entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "sd.2"), ct);

      var blockedWrite = sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "sd.3"), ct).AsTask();
      await Assert.That(blockedWrite.IsCompleted).IsFalse();

      var disposeTask = sharded.DisposeAsync().AsTask();

      await Assert.That(async () => await blockedWrite).Throws<ChannelClosedException>();

      inner.ReleaseWriteGate();
      await disposeTask;

      await Assert.That(inner.Snapshot().Select(static r => r.EventCode).SequenceEqual(["sd.1", "sd.2"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorWriteGuardsAndNonPositiveShardCountClampingWorkCleanly(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();

      await Assert.That(() => new ShardedBufferedAuditSink((IAuditSink)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new ShardedBufferedAuditSink((Func<int, IAuditSink>)null!)).Throws<ArgumentNullException>();

      var inner = new NonFlushableAuditSink();
      var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 0,
            BoundedCapacityPerShard = 0,
            MaxBatchSize = 0,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await Assert.That(sharded.ShardCount).IsEqualTo(1);
      await Assert.That(async () => await sharded.WriteAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sharded.WriteBatchAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sharded.WriteBatchAsync([null!], ct)).Throws<ArgumentNullException>();

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "clamped.shard"), ct);
      await sharded.DisposeAsync();

      await Assert.That(inner.Count).IsEqualTo(1);
      await Assert.That(async () => await sharded.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow())], ct))
         .Throws<ObjectDisposedException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task WriteBatchAsyncWithNullElementDoesNotEnqueuePrecedingRecords(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 2,
            BoundedCapacityPerShard = 16,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      var validRecord = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "shard.atomic.valid");

      await Assert.That(async () => await sharded.WriteBatchAsync([validRecord, null!], ct))
         .Throws<ArgumentNullException>();

      await sharded.FlushAsync(ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(0);
   }

   private static async Task<(string[] Codes, long Dropped)> RunSingleShardOverflowScenarioAsync(
      AuditOverflowPolicy policy,
      DeterministicTimeProvider clock,
      CancellationToken ct)
   {
      var inner = new ScriptedAuditSink();
      var entered = inner.EnableWriteGate();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 2,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = policy
         });

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "o.1"), ct);
      await entered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "o.2"), ct);
      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "o.3"), ct);
      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "o.4"), ct);

      inner.ReleaseWriteGate();
      await sharded.CompleteAndFlushAsync(ct);

      return (inner.Snapshot().Select(static r => r.EventCode).ToArray(), sharded.DroppedCount);
   }

   private static AuditScopeKey FindScopeForShard(ShardedBufferedAuditSink sharded, int targetShard)
   {
      for (var i = 0; i < 10_000; i++)
      {
         var candidate = new AuditScopeKey("guild", string.Create(CultureInfo.InvariantCulture, $"shard-probe-{i}"));

         if (sharded.GetShardIndex(candidate) == targetShard)
         {
            return candidate;
         }
      }

      throw new InvalidOperationException("Unable to find scope mapping to requested shard.");
   }
}
