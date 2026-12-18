using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Buffering;

public sealed class BufferingSinksTests
{
   [Test]
   public async Task BufferedAuditSinkBatchesFlushesHandlesErrorsAndOverflowDeterministically()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var flushedSizes = new List<int>();
      var flushErrors = new List<Exception>();

      await using (var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 64,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.Wait,
            OnBatchFlushed = flushedSizes.Add,
            OnFlushError = flushErrors.Add
         }))
      {
         for (var i = 0; i < 6; i++)
         {
            clock.Advance(TimeSpan.FromMilliseconds(10));
            await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev." + i.ToString(CultureInfo.InvariantCulture)));
         }

         await sink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.batch")]);
         await sink.FlushAsync();

         await Assert.That(inner.Snapshot().Count).IsEqualTo(7);
         await Assert.That(inner.FlushCount).IsGreaterThanOrEqualTo(1);
         await Assert.That(flushedSizes.Sum()).IsEqualTo(7);

         inner.FailNextWrites(1);
         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.fail"));
         await sink.CompleteAndFlushAsync();

         await Assert.That(flushErrors.Count).IsEqualTo(1);
      }

      var gatedInner = new ScriptedAuditSink();
      var gateEntered = gatedInner.EnableWriteGate();
      var droppedCallbacks = 0;

      await using var dropSink = new BufferedAuditSink(
         gatedInner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.DropOldest,
            OnDropped = count => Interlocked.Add(ref droppedCallbacks, count)
         });

      await dropSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "first"));
      await gateEntered.WaitAsync(TimeSpan.FromSeconds(5));

      await dropSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "second"));
      await dropSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "third"));
      await dropSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "fourth"));

      gatedInner.ReleaseWriteGate();
      await dropSink.CompleteAndFlushAsync();

      await Assert.That(dropSink.DroppedCount).IsGreaterThanOrEqualTo(2);
      await Assert.That(droppedCallbacks).IsGreaterThanOrEqualTo(2);
      await Assert.That(dropSink.PendingCount).IsEqualTo(0);

      await dropSink.DisposeAsync();
      await dropSink.DisposeAsync();

      await Assert.That(async () => await dropSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
         .Throws<ObjectDisposedException>();
      await Assert.That(async () => await dropSink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow())]))
         .Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task ShardedBufferedAuditSinkPreservesPerScopeOrderAndComputesValidPerShardHashChains()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var store = new InMemoryAuditSink(hasher: hasher);
      var flushedTotal = 0;

      await Assert.That(() => new ShardedBufferedAuditSink(
         store,
         new ShardedBufferedAuditSinkOptions { AssignHashChainPerShard = true },
         hasher: null)).Throws<ArgumentNullException>();

      await Assert.That(() => new ShardedBufferedAuditSink(
         _ => null!,
         new ShardedBufferedAuditSinkOptions { ShardCount = 2 })).Throws<InvalidOperationException>();

      await using var sharded = new ShardedBufferedAuditSink(
         store,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            BoundedCapacityPerShard = 128,
            MaxBatchSize = 8,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.DropNewest,
            AssignHashChainPerShard = true,
            OnBatchFlushed = count => Interlocked.Add(ref flushedTotal, count)
         },
         hasher);

      await Assert.That(sharded.ShardCount).IsEqualTo(4);

      var scopeA = new AuditScopeKey("guild", "g-alpha");
      var scopeB = new AuditScopeKey("guild", "g-beta");
      await Assert.That(sharded.GetShardIndex(scopeA)).IsEqualTo(sharded.GetShardIndex(scopeA));

      var batch = new List<AuditRecord>();

      for (var i = 1; i <= 12; i++)
      {
         clock.Advance(TimeSpan.FromMilliseconds(5));
         var recA = TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-alpha", eventCode: "a." + i.ToString(CultureInfo.InvariantCulture));
         await sharded.WriteAsync(recA);

         clock.Advance(TimeSpan.FromMilliseconds(5));
         batch.Add(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-beta", eventCode: "b." + i.ToString(CultureInfo.InvariantCulture)));
      }

      await sharded.WriteBatchAsync(batch);
      await sharded.FlushAsync();

      await Assert.That(store.Count).IsEqualTo(24);
      await Assert.That(flushedTotal).IsEqualTo(24);

      var verifyA = await store.VerifyChainAsync(scopeA);
      var verifyB = await store.VerifyChainAsync(scopeB);

      await Assert.That(verifyA.IsValid).IsTrue();
      await Assert.That(verifyA.VerifiedCount).IsEqualTo(12);
      await Assert.That(verifyB.IsValid).IsTrue();
      await Assert.That(verifyB.VerifiedCount).IsEqualTo(12);

      var gatedInner = new ScriptedAuditSink();
      var entered = gatedInner.EnableWriteGate();
      var dropped = 0;

      await using var dropSharded = new ShardedBufferedAuditSink(
         gatedInner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 1,
            BoundedCapacityPerShard = 1,
            MaxBatchSize = 1,
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.DropWrite,
            OnDropped = c => Interlocked.Add(ref dropped, c)
         });

      await dropSharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "s.1"));
      await entered.WaitAsync(TimeSpan.FromSeconds(5));

      await dropSharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "s.2"));
      await dropSharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "s.3"));

      gatedInner.ReleaseWriteGate();
      await dropSharded.CompleteAndFlushAsync();

      await Assert.That(dropSharded.DroppedCount).IsGreaterThanOrEqualTo(1);
      await Assert.That(dropped).IsGreaterThanOrEqualTo(1);

      await dropSharded.DisposeAsync();
      await dropSharded.DisposeAsync();

      await Assert.That(async () => await dropSharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
         .Throws<ObjectDisposedException>();
   }
}
