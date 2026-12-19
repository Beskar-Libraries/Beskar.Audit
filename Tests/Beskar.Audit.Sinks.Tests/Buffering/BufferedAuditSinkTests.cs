using System.Globalization;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Buffering;

public sealed class BufferedAuditSinkTests
{
   [Test]
   [Timeout(10_000)]
   public async Task OverflowPolicyDropOldestDropsOldestQueuedAndRetainsNewestRecords(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();
      var droppedCallbacks = 0;

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 2,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.DropOldest,
            OnDropped = count => Interlocked.Add(ref droppedCallbacks, count)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "r.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "r.2"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "r.3"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "r.4"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(4), eventCode: "r.5"), ct);

      inner.ReleaseWriteGate();
      await sink.CompleteAndFlushAsync(ct);

      var codes = inner.Snapshot().Select(static r => r.EventCode).ToArray();

      await Assert.That(sink.DroppedCount).IsEqualTo(2);
      await Assert.That(Volatile.Read(ref droppedCallbacks)).IsEqualTo(2);
      await Assert.That(codes.SequenceEqual(["r.1", "r.4", "r.5"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task OverflowPolicyDropNewestDropsNewestQueuedAndRetainsOlderPlusIncoming(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();
      var droppedCallbacks = 0;

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 2,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.DropNewest,
            OnDropped = count => Interlocked.Add(ref droppedCallbacks, count)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "r.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "r.2"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "r.3"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "r.4"), ct);

      inner.ReleaseWriteGate();
      await sink.CompleteAndFlushAsync(ct);

      var codes = inner.Snapshot().Select(static r => r.EventCode).ToArray();

      await Assert.That(sink.DroppedCount).IsEqualTo(1);
      await Assert.That(Volatile.Read(ref droppedCallbacks)).IsEqualTo(1);
      await Assert.That(codes.SequenceEqual(["r.1", "r.2", "r.4"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task OverflowPolicyDropWriteDropsIncomingRecordAndRetainsQueued(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();
      var droppedCallbacks = 0;

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 2,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.DropWrite,
            OnDropped = count => Interlocked.Add(ref droppedCallbacks, count)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "r.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "r.2"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "r.3"), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "r.4"), ct);

      inner.ReleaseWriteGate();
      await sink.CompleteAndFlushAsync(ct);

      var codes = inner.Snapshot().Select(static r => r.EventCode).ToArray();

      await Assert.That(sink.DroppedCount).IsEqualTo(1);
      await Assert.That(Volatile.Read(ref droppedCallbacks)).IsEqualTo(1);
      await Assert.That(codes.SequenceEqual(["r.1", "r.2", "r.3"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task OverflowPolicyWaitBlocksWhenFullAndDeliversAllRecordsAfterGateRelease(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "w.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "w.2"), ct);

      var blockedWrite = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "w.3"), ct).AsTask();

      await Assert.That(blockedWrite.IsCompleted).IsFalse();

      inner.ReleaseWriteGate();
      await blockedWrite.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await sink.CompleteAndFlushAsync(ct);

      var codes = inner.Snapshot().Select(static r => r.EventCode).ToArray();

      await Assert.That(sink.DroppedCount).IsEqualTo(0);
      await Assert.That(sink.PendingCount).IsEqualTo(0);
      await Assert.That(codes.SequenceEqual(["w.1", "w.2", "w.3"])).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task BatchSizesNeverExceedMaxBatchSizeDuringStreamingAndShutdownDrain(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 64,
            MaxBatchSize = 3,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      for (var i = 0; i < 3; i++)
      {
         await sink.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddMilliseconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"b.{i}")), ct);
      }

      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      for (var i = 3; i < 16; i++)
      {
         await sink.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow().AddMilliseconds(i),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"b.{i}")), ct);
      }

      var drainTask = sink.CompleteAndFlushAsync(ct);
      inner.ReleaseWriteGate();
      await drainTask;

      var batchSizes = inner.BatchSizesSnapshot();

      await Assert.That(inner.Snapshot().Count).IsEqualTo(16);
      await Assert.That(batchSizes.Sum()).IsEqualTo(16);
      await Assert.That(batchSizes.All(static size => size is >= 1 and <= 3)).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task RecoversAndContinuesFlushingAfterInnerSinkException(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var flushErrors = new List<Exception>();
      var flushedCounts = new List<int>();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 2,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OnFlushError = flushErrors.Add,
            OnBatchFlushed = flushedCounts.Add
         });

      inner.FailNextWrites(1);
      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "fail.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "fail.2")
      ], ct);

      await sink.FlushAsync(ct);

      await Assert.That(flushErrors.Count).IsEqualTo(1);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(0);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "ok.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "ok.2")
      ], ct);

      await sink.FlushAsync(ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
      await Assert.That(flushedCounts.Sum()).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task FlushAsyncCancellationPropagatesWhileInnerSinkIsBlockedAndSubsequentFlushSucceeds(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 8,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "block.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      using var cancelFlush = new CancellationTokenSource();
      var flushTask = sink.FlushAsync(cancelFlush.Token).AsTask();

      await cancelFlush.CancelAsync();

      await Assert.That(async () => await flushTask).Throws<OperationCanceledException>();

      inner.ReleaseWriteGate();
      await sink.FlushAsync(ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentFlushAsyncCallersAllCompleteOnceBatchFinishes(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "f.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "f.2"), ct);

      var flushTasks = new Task[4];

      for (var i = 0; i < flushTasks.Length; i++)
      {
         flushTasks[i] = sink.FlushAsync(ct).AsTask();
      }

      inner.ReleaseWriteGate();
      await Task.WhenAll(flushTasks);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
      await Assert.That(sink.PendingCount).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task DisposeAsyncRacingWithBlockedWaitWriterFailsBlockedWriterAndDrainsQueued(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

      var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "d.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "d.2"), ct);

      var blockedWrite = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "d.3"), ct).AsTask();
      await Assert.That(blockedWrite.IsCompleted).IsFalse();

      var disposeTask = sink.DisposeAsync().AsTask();

      await Assert.That(async () => await blockedWrite).Throws<ChannelClosedException>();

      inner.ReleaseWriteGate();
      await disposeTask;

      var codes = inner.Snapshot().Select(static r => r.EventCode).ToArray();

      await Assert.That(codes.SequenceEqual(["d.1", "d.2"])).IsTrue();
      await Assert.That(sink.PendingCount).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task MultiThreadedProducersUnderWaitPolicyDeliverEveryRecordWithZeroDrops(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 8,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      const int producerCount = 8;
      const int recordsPerProducer = 50;
      using var startBarrier = new CountdownEvent(producerCount);

      var producers = new Task[producerCount];

      for (var p = 0; p < producerCount; p++)
      {
         var producerId = p;
         producers[p] = Task.Run(
            async () =>
            {
               startBarrier.Signal();
               startBarrier.Wait(ct);

               for (var i = 0; i < recordsPerProducer; i++)
               {
                  var rec = TestRecordFactory.Create(
                     clock.GetUtcNow().AddMilliseconds((producerId * 1000) + i),
                     eventCode: string.Create(CultureInfo.InvariantCulture, $"mp.{producerId}.{i}"));

                  await sink.WriteAsync(rec, ct).ConfigureAwait(false);
               }
            },
            ct);
      }

      await Task.WhenAll(producers);
      await sink.CompleteAndFlushAsync(ct);

      await Assert.That(sink.DroppedCount).IsEqualTo(0);
      await Assert.That(sink.PendingCount).IsEqualTo(0);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(producerCount * recordsPerProducer);
   }

   [Test]
   [Timeout(10_000)]
   public async Task FlushAsyncWakesPartialBatchImmediatelyBeforeLongFlushIntervalExpires(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new NonFlushableAuditSink();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 10,
            FlushInterval = TimeSpan.FromSeconds(30)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "partial.wake"), ct);

      using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));

      await sink.FlushAsync(timeoutCts.Token);

      await Assert.That(inner.Count).IsEqualTo(1);
      await Assert.That(sink.PendingCount).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorAndWriteArgumentGuardsAndNonPositiveCapacitiesAreClamped(CancellationToken ct)
   {
      await Assert.That(() => new BufferedAuditSink(null!)).Throws<ArgumentNullException>();

      var clock = new DeterministicTimeProvider();
      var inner = new NonFlushableAuditSink();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 0,
            MaxBatchSize = 0,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      await Assert.That(async () => await sink.WriteAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync([null!], ct)).Throws<ArgumentNullException>();

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "clamped.1"), ct);
      await sink.CompleteAndFlushAsync(ct);

      await Assert.That(inner.Count).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task WriteBatchAsyncWithNullElementDoesNotEnqueuePrecedingRecords(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      await using var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromMilliseconds(20)
         });

      var validRecord = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "buf.atomic.valid");

      await Assert.That(async () => await sink.WriteBatchAsync([validRecord, null!], ct))
         .Throws<ArgumentNullException>();

      await sink.FlushAsync(ct);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(0);
   }
}
