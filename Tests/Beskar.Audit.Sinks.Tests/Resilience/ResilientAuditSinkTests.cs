using System.Globalization;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Resilience;

public sealed class ResilientAuditSinkTests
{
   [Test]
   [Timeout(10_000)]
   public async Task WriteAsyncAppliesExactExponentialBackoffCappedAt64x(CancellationToken ct)
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink { AlwaysFail = true };
      var retryAttempts = new List<int>();

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 8,
            BaseRetryDelay = TimeSpan.FromMilliseconds(10),
            CircuitBreakerFailureThreshold = 5,
            TimeProvider = clock,
            OnRetry = (_, attempt) => retryAttempts.Add(attempt)
         });

      var writeTask = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "backoff.single"), ct).AsTask();
      TimeSpan[] expectedDelays =
      [
         TimeSpan.FromMilliseconds(10),
         TimeSpan.FromMilliseconds(20),
         TimeSpan.FromMilliseconds(40),
         TimeSpan.FromMilliseconds(80),
         TimeSpan.FromMilliseconds(160),
         TimeSpan.FromMilliseconds(320),
         TimeSpan.FromMilliseconds(640),
         TimeSpan.FromMilliseconds(640)
      ];

      for (var i = 0; i < expectedDelays.Length; i++)
      {
         await clock.WaitForRecordedDelayCountAsync(i + 1, ct);

         await Assert.That(writeTask.IsCompleted).IsFalse();
         await Assert.That(clock.RecordedDelays[i]).IsEqualTo(expectedDelays[i]);

         clock.Advance(expectedDelays[i] - TimeSpan.FromMilliseconds(1));
         await Assert.That(writeTask.IsCompleted).IsFalse();

         clock.Advance(TimeSpan.FromMilliseconds(1));
      }

      await Assert.That(async () => await writeTask).Throws<IOException>();
      await Assert.That(retryAttempts.SequenceEqual([1, 2, 3, 4, 5, 6, 7, 8])).IsTrue();
      await Assert.That(clock.RecordedDelays.Count).IsEqualTo(8);
   }

   [Test]
   [Timeout(10_000)]
   public async Task WriteBatchAsyncAppliesExactExponentialBackoffCappedAt64x(CancellationToken ct)
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink { AlwaysFail = true };

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 7,
            BaseRetryDelay = TimeSpan.FromMilliseconds(5),
            CircuitBreakerFailureThreshold = 5,
            TimeProvider = clock
         });

      var batchTask = sink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "backoff.batch")], ct).AsTask();
      TimeSpan[] expectedDelays =
      [
         TimeSpan.FromMilliseconds(5),
         TimeSpan.FromMilliseconds(10),
         TimeSpan.FromMilliseconds(20),
         TimeSpan.FromMilliseconds(40),
         TimeSpan.FromMilliseconds(80),
         TimeSpan.FromMilliseconds(160),
         TimeSpan.FromMilliseconds(320)
      ];

      for (var i = 0; i < expectedDelays.Length; i++)
      {
         await clock.WaitForRecordedDelayCountAsync(i + 1, ct);
         await Assert.That(clock.RecordedDelays[i]).IsEqualTo(expectedDelays[i]);
         clock.Advance(expectedDelays[i]);
      }

      await Assert.That(async () => await batchTask).Throws<IOException>();
      await Assert.That(clock.RecordedDelays.Count).IsEqualTo(7);
   }

   [Test]
   [Timeout(10_000)]
   public async Task WriteAsyncCancellationMidBackoffAbortsImmediatelyWithoutExtraAttemptOrCircuitTrip(CancellationToken ct)
   {
      var clock = new ManualTimerTimeProvider();
      var attempts = 0;
      var primary = new DelegateAuditSink((_, _) =>
      {
         Interlocked.Increment(ref attempts);
         throw new IOException("Transient failure.");
      });

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 3,
            BaseRetryDelay = TimeSpan.FromSeconds(10),
            CircuitBreakerFailureThreshold = 1,
            TimeProvider = clock
         });

      using var callerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      var writeTask = sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow()), callerCts.Token).AsTask();

      await clock.WaitForRecordedDelayCountAsync(1, ct);
      await callerCts.CancelAsync();

      await Assert.That(async () => await writeTask).Throws<OperationCanceledException>();
      await Assert.That(Volatile.Read(ref attempts)).IsEqualTo(1);
      await Assert.That(sink.IsCircuitOpen).IsFalse();
      await Assert.That(clock.ActiveTimerCount).IsEqualTo(0);
   }

   [Test]
   public async Task HalfOpenProbeFailureImmediatelyReopensCircuitBreaker()
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink { AlwaysFail = true };

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 0,
            BaseRetryDelay = TimeSpan.Zero,
            CircuitBreakerFailureThreshold = 2,
            CircuitBreakerOpenDuration = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(30));
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(29));
      await Assert.That(sink.IsCircuitOpen).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(1));
      await Assert.That(sink.IsCircuitOpen).IsFalse();
   }

   [Test]
   public async Task HalfOpenProbeSuccessViaWriteAsyncResetsConsecutiveFailureCounter()
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink { AlwaysFail = true };

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 0,
            BaseRetryDelay = TimeSpan.Zero,
            CircuitBreakerFailureThreshold = 3,
            CircuitBreakerOpenDuration = TimeSpan.FromSeconds(15),
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      for (var i = 0; i < 3; i++)
      {
         await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      }

      await Assert.That(sink.IsCircuitOpen).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(15));
      primary.AlwaysFail = false;

      await sink.WriteAsync(record);
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      primary.AlwaysFail = true;

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();
   }

   [Test]
   public async Task HalfOpenProbeSuccessViaWriteBatchAsyncResetsConsecutiveFailureCounter()
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink { AlwaysFail = true };

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 0,
            BaseRetryDelay = TimeSpan.Zero,
            CircuitBreakerFailureThreshold = 2,
            CircuitBreakerOpenDuration = TimeSpan.FromSeconds(10),
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await sink.WriteBatchAsync([record])).Throws<IOException>();
      await Assert.That(async () => await sink.WriteBatchAsync([record])).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(10));
      primary.AlwaysFail = false;

      await sink.WriteBatchAsync([record]);
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      primary.AlwaysFail = true;

      await Assert.That(async () => await sink.WriteBatchAsync([record])).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await Assert.That(async () => await sink.WriteBatchAsync([record])).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();
   }

   [Test]
   public async Task InterveningSuccessResetsPartialFailureStreak()
   {
      var clock = new ManualTimerTimeProvider();
      var primary = new ScriptedAuditSink();

      await using var sink = new ResilientAuditSink(
         primary,
         new ResilientAuditSinkOptions
         {
            MaxRetries = 0,
            BaseRetryDelay = TimeSpan.Zero,
            CircuitBreakerFailureThreshold = 3,
            TimeProvider = clock
         });

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      primary.FailNextWrites(2);
      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      await sink.WriteAsync(record);

      primary.FailNextWrites(2);
      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsFalse();

      primary.FailNextWrites(1);
      await Assert.That(async () => await sink.WriteAsync(record)).Throws<IOException>();
      await Assert.That(sink.IsCircuitOpen).IsTrue();
   }

   [Test]
   public async Task CircuitOpenOnWriteBatchAsyncSpillsEntireBatchToWalWithoutCallingPrimary()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primaryCalls = 0;
         var shouldFail = true;
         var delivered = new List<AuditRecord>();

         var primary = new DelegateAuditSink(
            (record, _) =>
            {
               Interlocked.Increment(ref primaryCalls);

               if (shouldFail)
               {
                  throw new IOException("Primary unavailable.");
               }

               delivered.Add(record);
               return ValueTask.CompletedTask;
            },
            (records, _) =>
            {
               Interlocked.Increment(ref primaryCalls);

               if (shouldFail)
               {
                  throw new IOException("Primary unavailable.");
               }

               delivered.AddRange(records);
               return ValueTask.CompletedTask;
            });

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               CircuitBreakerOpenDuration = TimeSpan.FromMinutes(5),
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "trip.1"));
         await Assert.That(sink.IsCircuitOpen).IsTrue();
         await Assert.That(Volatile.Read(ref primaryCalls)).IsEqualTo(1);

         var b1 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "open.batch.1");
         var b2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "open.batch.2");

         await sink.WriteBatchAsync([b1, b2]);

         await Assert.That(Volatile.Read(ref primaryCalls)).IsEqualTo(1);

         shouldFail = false;
         var replayed = await sink.ReplayFallbackAsync();

         await Assert.That(replayed).IsEqualTo(3);
         await Assert.That(delivered.Count).IsEqualTo(3);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task CallerCancellationDuringPrimaryWriteDoesNotRetryRecordFailureInvokeCallbacksOrSpill()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primaryCalls = 0;
         var errors = 0;
         var retries = 0;
         var spills = 0;

         var primary = new DelegateAuditSink((_, token) =>
         {
            Interlocked.Increment(ref primaryCalls);
            token.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
         });

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 3,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               FallbackWalDirectory = tempWal,
               TimeProvider = clock,
               OnError = (_, _) => Interlocked.Increment(ref errors),
               OnRetry = (_, _) => Interlocked.Increment(ref retries),
               OnFallbackSpill = _ => Interlocked.Increment(ref spills)
            });

         using var cts = new CancellationTokenSource();
         await cts.CancelAsync();

         var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "caller.cancelled");

         await Assert.That(async () => await sink.WriteAsync(record, cts.Token)).Throws<OperationCanceledException>();
         await Assert.That(async () => await sink.WriteBatchAsync([record], cts.Token)).Throws<OperationCanceledException>();

         await Assert.That(Volatile.Read(ref primaryCalls)).IsEqualTo(2);
         await Assert.That(Volatile.Read(ref errors)).IsEqualTo(0);
         await Assert.That(Volatile.Read(ref retries)).IsEqualTo(0);
         await Assert.That(Volatile.Read(ref spills)).IsEqualTo(0);
         await Assert.That(sink.IsCircuitOpen).IsFalse();
         await Assert.That(await sink.ReplayFallbackAsync()).IsEqualTo(0);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task InternalTimeoutTaskCanceledExceptionRetriesSpillsAndTripsCircuit()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var retries = 0;
         var spills = 0;

         await using var sink = new ResilientAuditSink(
            new TimeoutThrowingAuditSink(),
            new ResilientAuditSinkOptions
            {
               MaxRetries = 2,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 2,
               CircuitBreakerOpenDuration = TimeSpan.FromMinutes(1),
               FallbackWalDirectory = tempWal,
               TimeProvider = clock,
               OnRetry = (_, _) => Interlocked.Increment(ref retries),
               OnFallbackSpill = _ => Interlocked.Increment(ref spills)
            });

         var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "timeout.single");
         var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "timeout.batch");

         await sink.WriteAsync(r1);
         await Assert.That(sink.IsCircuitOpen).IsFalse();

         await sink.WriteBatchAsync([r2]);
         await Assert.That(sink.IsCircuitOpen).IsTrue();

         await Assert.That(Volatile.Read(ref retries)).IsEqualTo(4);
         await Assert.That(Volatile.Read(ref spills)).IsEqualTo(2);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task ReplayFallbackAsyncPreservesWalFileWhenPrimaryFailsAndSucceedsOnRetry()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primary = new ScriptedAuditSink { AlwaysFail = true };

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wal.keep.1"));
         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "wal.keep.2"));

         await Assert.That(async () => await sink.ReplayFallbackAsync()).Throws<IOException>();
         await Assert.That(Directory.GetFiles(tempWal, "wal-fallback-*.ndjson").Length).IsGreaterThanOrEqualTo(1);
         await Assert.That(sink.IsCircuitOpen).IsTrue();

         primary.AlwaysFail = false;

         var replayed = await sink.ReplayFallbackAsync();

         await Assert.That(replayed).IsEqualTo(2);
         await Assert.That(sink.IsCircuitOpen).IsFalse();
         await Assert.That(primary.Snapshot().Count).IsEqualTo(2);
         await Assert.That(Directory.GetFiles(tempWal, "wal-fallback-*.ndjson").Length).IsEqualTo(0);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task ReplayFallbackAsyncChunksRecordsExceeding256InBatchesOf256()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primary = new ScriptedAuditSink { AlwaysFail = true };

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               CircuitBreakerOpenDuration = TimeSpan.FromMinutes(10),
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         var records = new List<AuditRecord>(600);

         for (var i = 0; i < 600; i++)
         {
            records.Add(TestRecordFactory.Create(
               clock.GetUtcNow().AddMilliseconds(i),
               eventCode: string.Create(CultureInfo.InvariantCulture, $"wal.chunk.{i}")));
         }

         await sink.WriteBatchAsync(records);

         primary.AlwaysFail = false;
         var replayed = await sink.ReplayFallbackAsync();

         await Assert.That(replayed).IsEqualTo(600);
         await Assert.That(primary.Snapshot().Count).IsEqualTo(600);
         await Assert.That(primary.BatchSizesSnapshot().SequenceEqual([256, 256, 88])).IsTrue();
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task WalPersistsAcrossSinkRestartAndReplaysFromFreshInstance()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var deadPrimary = new ScriptedAuditSink { AlwaysFail = true };

         await using (var firstSink = new ResilientAuditSink(
            deadPrimary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            }))
         {
            await firstSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "restart.1"));
            await firstSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "restart.2"));
         }

         var recoveredPrimary = new ScriptedAuditSink();

         await using var secondSink = new ResilientAuditSink(
            recoveredPrimary,
            new ResilientAuditSinkOptions
            {
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         var replayed = await secondSink.ReplayFallbackAsync();

         await Assert.That(replayed).IsEqualTo(2);
         await Assert.That(recoveredPrimary.Snapshot().Select(static r => r.EventCode).SequenceEqual(["restart.1", "restart.2"])).IsTrue();
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentReplayFallbackAsyncCallsAreSerializedWithNoDuplicates(CancellationToken ct)
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primary = new ScriptedAuditSink { AlwaysFail = true };

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         await sink.WriteBatchAsync(
         [
            TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "conc.1"),
            TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "conc.2"),
            TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "conc.3")
         ], ct);

         primary.AlwaysFail = false;
         var replayEntered = primary.EnableWriteGate();

         var replay1 = sink.ReplayFallbackAsync(ct).AsTask();
         await replayEntered.WaitAsync(TimeSpan.FromSeconds(3), ct);

         var replay2 = sink.ReplayFallbackAsync(ct).AsTask();
         await Assert.That(replay2.IsCompleted).IsFalse();

         primary.ReleaseWriteGate();

         var results = await Task.WhenAll(replay1, replay2);

         await Assert.That(results[0] + results[1]).IsEqualTo(3);
         await Assert.That(primary.Snapshot().Count).IsEqualTo(3);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task UnwritableFallbackWalDirectoryPropagatesIoErrorOnSpill()
   {
      var rootDir = CreateTempDir();
      var walPath = Path.Combine(rootDir, "wal");

      try
      {
         var clock = new ManualTimerTimeProvider();
         var primary = new ScriptedAuditSink { AlwaysFail = true };

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               FallbackWalDirectory = walPath,
               TimeProvider = clock
            });

         Directory.Delete(walPath, recursive: true);
         await File.WriteAllTextAsync(walPath, "blocking-file");

         await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
            .Throws<IOException>();
      }
      finally
      {
         CleanupTempDir(rootDir);
      }
   }

   [Test]
   public async Task SyncAndAsyncDisposePreventSubsequentWritesAndWalReplay()
   {
      var tempWalA = CreateTempDir();
      var tempWalB = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var record = TestRecordFactory.Create(clock.GetUtcNow());

         var syncSink = new ResilientAuditSink(
            new ScriptedAuditSink(),
            new ResilientAuditSinkOptions { FallbackWalDirectory = tempWalA });

         syncSink.Dispose();
         syncSink.Dispose();

         await Assert.That(async () => await syncSink.WriteAsync(record)).Throws<ObjectDisposedException>();
         await Assert.That(async () => await syncSink.WriteBatchAsync([record])).Throws<ObjectDisposedException>();
         await Assert.That(async () => await syncSink.ReplayFallbackAsync()).Throws<ObjectDisposedException>();

         var asyncSink = new ResilientAuditSink(
            new ScriptedAuditSink(),
            new ResilientAuditSinkOptions { FallbackWalDirectory = tempWalB });

         await asyncSink.DisposeAsync();
         await asyncSink.DisposeAsync();

         await Assert.That(async () => await asyncSink.WriteAsync(record)).Throws<ObjectDisposedException>();
         await Assert.That(async () => await asyncSink.WriteBatchAsync([record])).Throws<ObjectDisposedException>();
         await Assert.That(async () => await asyncSink.ReplayFallbackAsync()).Throws<ObjectDisposedException>();
      }
      finally
      {
         CleanupTempDir(tempWalA);
         CleanupTempDir(tempWalB);
      }
   }

   [Test]
   public async Task ReplayFallbackAsyncThrowsObjectDisposedExceptionAfterDisposeEvenWithoutFallbackWal()
   {
      var syncSink = new ResilientAuditSink(
         new ScriptedAuditSink(),
         new ResilientAuditSinkOptions { FallbackWalDirectory = null });

      syncSink.Dispose();

      await Assert.That(async () => await syncSink.ReplayFallbackAsync())
         .Throws<ObjectDisposedException>();

      var asyncSink = new ResilientAuditSink(
         new ScriptedAuditSink(),
         new ResilientAuditSinkOptions { FallbackWalDirectory = null });

      await asyncSink.DisposeAsync();

      await Assert.That(async () => await asyncSink.ReplayFallbackAsync())
         .Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task CallbacksReceiveExactSinkNameAttemptNumberAndExceptionInstance()
   {
      var tempWal = CreateTempDir();

      try
      {
         var clock = new ManualTimerTimeProvider();
         var thrown = new InvalidDataException("Exact failure cause.");
         var primary = new DelegateAuditSink((_, _) => throw thrown);
         var errors = new List<(string Name, Exception Ex)>();
         var retries = new List<(string Name, int Attempt)>();
         var spills = new List<Exception>();

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 2,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 5,
               FallbackWalDirectory = tempWal,
               SinkName = "siem-eu-west",
               TimeProvider = clock,
               OnError = (name, ex) => errors.Add((name, ex)),
               OnRetry = (name, attempt) => retries.Add((name, attempt)),
               OnFallbackSpill = ex => spills.Add(ex)
            });

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "cb.check"));

         await Assert.That(errors.Count).IsEqualTo(3);
         await Assert.That(errors.All(e => e.Name == "siem-eu-west" && ReferenceEquals(e.Ex, thrown))).IsTrue();
         await Assert.That(retries.SequenceEqual([("siem-eu-west", 1), ("siem-eu-west", 2)])).IsTrue();
         await Assert.That(spills.Count).IsEqualTo(1);
         await Assert.That(ReferenceEquals(spills[0], thrown)).IsTrue();
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task FlushAsyncFlushesPrimaryAndWalAndHandlesNonFlushablePrimary()
   {
      var tempWal = CreateTempDir();

      try
      {
         var flushablePrimary = new ScriptedAuditSink();

         await using var sinkA = new ResilientAuditSink(
            flushablePrimary,
            new ResilientAuditSinkOptions { FallbackWalDirectory = tempWal });

         await sinkA.FlushAsync();
         await Assert.That(flushablePrimary.FlushCount).IsEqualTo(1);

         var nonFlushablePrimary = new NonFlushableAuditSink();
         await using var sinkB = new ResilientAuditSink(nonFlushablePrimary);

         await sinkB.FlushAsync();
         await Assert.That(nonFlushablePrimary.Count).IsEqualTo(0);
      }
      finally
      {
         CleanupTempDir(tempWal);
      }
   }

   [Test]
   public async Task ConstructorAndWriteMethodsGuardNullArguments()
   {
      await Assert.That(() => new ResilientAuditSink(null!)).Throws<ArgumentNullException>();

      await using var sink = new ResilientAuditSink(new ScriptedAuditSink());

      await Assert.That(async () => await sink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
   }

   private static string CreateTempDir()
      => Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-" + Guid.NewGuid().ToString("N"));

   private static void CleanupTempDir(string path)
   {
      if (Directory.Exists(path))
      {
         Directory.Delete(path, recursive: true);
      }
   }
}
