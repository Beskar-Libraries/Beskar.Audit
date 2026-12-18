using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Buffering;

public sealed class BufferingEdgeTests
{
   [Test]
   [Timeout(10_000)]
   public async Task BufferedAuditSinkFlushDoesNotHangAfterCancelledWriteOnFullChannel(CancellationToken ct)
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
            FlushInterval = TimeSpan.FromSeconds(10),
            OverflowPolicy = AuditOverflowPolicy.Wait
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "buf.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(3), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "buf.2"), ct);

      using var cancelled = new CancellationTokenSource();
      await cancelled.CancelAsync();

      await Assert.That(async () => await sink.WriteAsync(
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "buf.cancelled"),
         cancelled.Token)).Throws<OperationCanceledException>();

      inner.ReleaseWriteGate();

      using var flushTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
      flushTimeout.CancelAfter(TimeSpan.FromSeconds(1));

      await sink.FlushAsync(flushTimeout.Token);

      await Assert.That(sink.PendingCount).IsEqualTo(0);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ShardedBufferedAuditSinkFlushDoesNotHangAfterCancelledWriteOnFullShard(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var workerEntered = inner.EnableWriteGate();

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

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "shard.1"), ct);
      await workerEntered.WaitAsync(TimeSpan.FromSeconds(3), ct);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "shard.2"), ct);

      using var cancelled = new CancellationTokenSource();
      await cancelled.CancelAsync();

      await Assert.That(async () => await sink.WriteAsync(
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "shard.cancelled"),
         cancelled.Token)).Throws<OperationCanceledException>();

      inner.ReleaseWriteGate();

      using var flushTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
      flushTimeout.CancelAfter(TimeSpan.FromSeconds(1));

      await sink.FlushAsync(flushTimeout.Token);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(2);
   }

   [Test]
   public async Task BufferedAuditSinkDisposeAsyncFlushesInnerFlushableSink()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      var sink = new BufferedAuditSink(
         inner,
         new BufferedAuditSinkOptions
         {
            BoundedCapacity = 16,
            MaxBatchSize = 4,
            FlushInterval = TimeSpan.FromSeconds(5)
         });

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "buf.dispose"));
      await sink.DisposeAsync();

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);
      await Assert.That(inner.FlushCount).IsGreaterThanOrEqualTo(1);
   }
}
