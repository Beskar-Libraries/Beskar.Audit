using System.Collections.Concurrent;
using System.Globalization;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Outbox;

public sealed class EfCoreOutboxRelayConcurrencyAndEdgeTests
{
   [Test]
   public async Task ConcurrentRelaysRacingOnSingleRowClaimAtomicallyWithZeroDuplicates()
   {
      var clock = new DeterministicTimeProvider();
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var plainOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      var setupFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(plainOptions));

      await using (var init = setupFactory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         setupFactory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "outbox.race.single"));

      var selectedCount = 0;
      var bothSelected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var barrierInterceptor = new CallbackDbCommandInterceptor
      {
         OnReaderExecutedAsync = async (cmd, ct) =>
         {
            if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("AuditOutboxEntity", StringComparison.OrdinalIgnoreCase))
            {
               if (Interlocked.Increment(ref selectedCount) == 2)
               {
                  bothSelected.TrySetResult();
               }

               await bothSelected.Task.WaitAsync(ct);
            }
         }
      };

      var racingOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(barrierInterceptor)
         .Options;

      var racingFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(racingOptions));
      var delivered = new ConcurrentBag<AuditRecordId>();

      var target = new CallbackOutboxSink((record, _) =>
      {
         delivered.Add(record.Id);
         return ValueTask.CompletedTask;
      });

      var relayA = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         racingFactory,
         target,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      var relayB = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         racingFactory,
         target,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      var results = await Task.WhenAll(
         relayA.ProcessBatchAsync().AsTask(),
         relayB.ProcessBatchAsync().AsTask());

      var totalProcessed = results[0].Processed + results[1].Processed;

      await Assert.That(totalProcessed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);
      await Assert.That(await relayA.GetPendingCountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task ConcurrentRelaysRacingOnMultipleRowsDeliverEveryRowExactlyOnce()
   {
      var clock = new DeterministicTimeProvider();
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var plainOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      var setupFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(plainOptions));

      await using (var init = setupFactory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         setupFactory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      var records = Enumerable.Range(0, 6).Select(i =>
      {
         clock.Advance(TimeSpan.FromSeconds(1));
         return TestRecordFactory.Create(
            clock.GetUtcNow(),
            eventCode: "outbox.race." + i.ToString(CultureInfo.InvariantCulture));
      }).ToArray();

      await sink.WriteBatchAsync(records);

      var selectedCount = 0;
      var bothSelected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var barrierInterceptor = new CallbackDbCommandInterceptor
      {
         OnReaderExecutedAsync = async (cmd, ct) =>
         {
            if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("AuditOutboxEntity", StringComparison.OrdinalIgnoreCase))
            {
               if (Interlocked.Increment(ref selectedCount) == 2)
               {
                  bothSelected.TrySetResult();
               }

               await bothSelected.Task.WaitAsync(ct);
            }
         }
      };

      var racingOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(barrierInterceptor)
         .Options;

      var racingFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(racingOptions));
      var deliveredCodes = new ConcurrentBag<string>();

      var target = new CallbackOutboxSink((record, _) =>
      {
         deliveredCodes.Add(record.EventCode);
         return ValueTask.CompletedTask;
      });

      var relayA = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         racingFactory,
         target,
         new EfCoreAuditOutboxRelayOptions { BatchSize = 10, TimeProvider = clock });

      var relayB = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         racingFactory,
         target,
         new EfCoreAuditOutboxRelayOptions { BatchSize = 10, TimeProvider = clock });

      var results = await Task.WhenAll(
         relayA.ProcessBatchAsync().AsTask(),
         relayB.ProcessBatchAsync().AsTask());

      await Assert.That(results[0].Processed + results[1].Processed).IsEqualTo(6);
      await Assert.That(deliveredCodes.Count).IsEqualTo(6);
      await Assert.That(deliveredCodes.Distinct(StringComparer.Ordinal).Count()).IsEqualTo(6);
      await Assert.That(await relayA.GetPendingCountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task ExpiredLeaseRecoveryAllowsSecondRelayToClaimAfterThirtySeconds()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "outbox.lease"));

      using var cts = new CancellationTokenSource();

      var crashingTarget = new CallbackOutboxSink((_, _) =>
      {
         cts.Cancel();
         throw new OperationCanceledException(cts.Token);
      });

      var crashedRelay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         crashingTarget,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      await Assert.That(async () => await crashedRelay.ProcessBatchAsync(cts.Token))
         .Throws<OperationCanceledException>();

      var healthyTarget = new FlakyOutboxSink();
      var healthyRelay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         healthyTarget,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      clock.Advance(TimeSpan.FromSeconds(29));
      var beforeExpiry = await healthyRelay.ProcessBatchAsync();

      await Assert.That(beforeExpiry.Processed).IsEqualTo(0);
      await Assert.That(healthyTarget.Delivered.Count).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(1));
      var afterExpiry = await healthyRelay.ProcessBatchAsync();

      await Assert.That(afterExpiry.Processed).IsEqualTo(1);
      await Assert.That(healthyTarget.Delivered.Count).IsEqualTo(1);
      await Assert.That(healthyTarget.Delivered[0].EventCode).IsEqualTo("outbox.lease");
      await Assert.That(await healthyRelay.GetPendingCountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task MidBatchCancellationPersistsAlreadyProcessedItemsViaCancellationTokenNone()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      var t0 = clock.GetUtcNow();

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "cancel.1"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "cancel.2"),
         TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "cancel.3")
      ]);

      clock.Advance(TimeSpan.FromSeconds(5));

      using var cts = new CancellationTokenSource();
      var delivered = new List<string>();

      var cancelingSink = new CallbackOutboxSink((record, ct) =>
      {
         if (record.EventCode == "cancel.2")
         {
            cts.Cancel();
            ct.ThrowIfCancellationRequested();
         }

         delivered.Add(record.EventCode);
         return ValueTask.CompletedTask;
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         cancelingSink,
         new EfCoreAuditOutboxRelayOptions { BatchSize = 10, TimeProvider = clock });

      await Assert.That(async () => await relay.ProcessBatchAsync(cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(delivered.SequenceEqual(["cancel.1"])).IsTrue();

      await using var verifyDb = factory.CreateDbContext();
      var rows = await verifyDb.Set<AuditOutboxEntity>()
         .OrderBy(o => o.CreatedAtUtcTicks)
         .ToListAsync();

      await Assert.That(rows[0].ProcessedAtUtcTicks).IsNotNull();
      await Assert.That(rows[1].ProcessedAtUtcTicks).IsNull();
      await Assert.That(rows[2].ProcessedAtUtcTicks).IsNull();
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task OnDeliveryErrorThrowingExceptionIsSwallowedAndPreservesProcessedItems()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      var t0 = clock.GetUtcNow();

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "cb.1"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "cb.2"),
         TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "cb.3")
      ]);

      clock.Advance(TimeSpan.FromSeconds(5));

      var delivered = new List<string>();
      var callbackInvocations = 0;

      var selectiveSink = new CallbackOutboxSink((record, _) =>
      {
         if (record.EventCode == "cb.2")
         {
            throw new IOException("Simulated failure on second item.");
         }

         delivered.Add(record.EventCode);
         return ValueTask.CompletedTask;
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         selectiveSink,
         new EfCoreAuditOutboxRelayOptions
         {
            BatchSize = 10,
            TimeProvider = clock,
            OnDeliveryError = _ =>
            {
               callbackInvocations++;
               throw new InvalidOperationException("Exploding user error callback!");
            }
         });

      var result = await relay.ProcessBatchAsync();

      await Assert.That(result.Processed).IsEqualTo(2);
      await Assert.That(result.Failed).IsEqualTo(1);
      await Assert.That(result.DeadLettered).IsEqualTo(0);
      await Assert.That(callbackInvocations).IsEqualTo(1);
      await Assert.That(delivered.SequenceEqual(["cb.1", "cb.3"])).IsTrue();
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(1);

      await using var verifyDb = factory.CreateDbContext();
      var rows = await verifyDb.Set<AuditOutboxEntity>()
         .OrderBy(o => o.CreatedAtUtcTicks)
         .ToListAsync();

      await Assert.That(rows[0].ProcessedAtUtcTicks).IsNotNull();
      await Assert.That(rows[1].ProcessedAtUtcTicks).IsNull();
      await Assert.That(rows[1].AttemptCount).IsEqualTo(1);
      await Assert.That(rows[2].ProcessedAtUtcTicks).IsNotNull();
   }

   [Test]
   public async Task ExponentialBackoffProgressesDoublingAndClampsAtMaxRetryDelay()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "backoff.item"));

      var failingSink = new FlakyOutboxSink { ShouldFail = true };
      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         failingSink,
         new EfCoreAuditOutboxRelayOptions
         {
            MaxAttempts = 6,
            BaseRetryDelay = TimeSpan.FromSeconds(2),
            MaxRetryDelay = TimeSpan.FromSeconds(10),
            TimeProvider = clock
         });

      int[] expectedDelaysSeconds = [2, 4, 8, 10, 10];

      for (var attempt = 0; attempt < expectedDelaysSeconds.Length; attempt++)
      {
         var beforeCall = clock.GetUtcNow();
         var batch = await relay.ProcessBatchAsync();

         await Assert.That(batch.Failed).IsEqualTo(1);
         await Assert.That(batch.DeadLettered).IsEqualTo(0);

         await using var db = factory.CreateDbContext();
         var row = await db.Set<AuditOutboxEntity>().SingleAsync();
         var expectedNextTicks = beforeCall.AddSeconds(expectedDelaysSeconds[attempt]).UtcTicks;

         await Assert.That(row.AttemptCount).IsEqualTo(attempt + 1);
         await Assert.That(row.NextAttemptAtUtcTicks).IsEqualTo(expectedNextTicks);

         clock.Advance(TimeSpan.FromSeconds(expectedDelaysSeconds[attempt] - 1));
         var tooEarly = await relay.ProcessBatchAsync();
         await Assert.That(tooEarly.Failed).IsEqualTo(0);

         clock.Advance(TimeSpan.FromSeconds(1));
      }

      var finalBatch = await relay.ProcessBatchAsync();

      await Assert.That(finalBatch.DeadLettered).IsEqualTo(1);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task ZeroBaseRetryDelayOverridesRelationalLeaseToAllowImmediateRetry()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "zero.delay"));

      var target = new FlakyOutboxSink { ShouldFail = true };
      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         target,
         new EfCoreAuditOutboxRelayOptions
         {
            MaxAttempts = 3,
            BaseRetryDelay = TimeSpan.Zero,
            MaxRetryDelay = TimeSpan.FromSeconds(10),
            TimeProvider = clock
         });

      var first = await relay.ProcessBatchAsync();
      await Assert.That(first.Failed).IsEqualTo(1);

      target.ShouldFail = false;

      var immediateRetry = await relay.ProcessBatchAsync();
      await Assert.That(immediateRetry.Processed).IsEqualTo(1);
      await Assert.That(target.Delivered.Count).IsEqualTo(1);
   }

   [Test]
   public async Task LastErrorTruncatesMessagesLongerThanOneThousandCharacters()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      var t0 = clock.GetUtcNow();

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "err.long"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "err.exact")
      ]);

      clock.Advance(TimeSpan.FromSeconds(2));

      var longMessage = new string('E', 1500);
      var exactMessage = new string('M', 1000);

      var failingSink = new CallbackOutboxSink((record, _) =>
      {
         var msg = record.EventCode == "err.long" ? longMessage : exactMessage;
         throw new InvalidOperationException(msg);
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         failingSink,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      await relay.ProcessBatchAsync();

      await using var verifyDb = factory.CreateDbContext();
      var rows = await verifyDb.Set<AuditOutboxEntity>()
         .OrderBy(o => o.CreatedAtUtcTicks)
         .ToListAsync();

      await Assert.That(rows[0].LastError!.Length).IsEqualTo(1000);
      await Assert.That(rows[0].LastError).IsEqualTo(longMessage[..1000]);
      await Assert.That(rows[1].LastError!.Length).IsEqualTo(1000);
      await Assert.That(rows[1].LastError).IsEqualTo(exactMessage);
   }

   [Test]
   public async Task BatchSizeOrdersByCreatedAtUtcTicksAscendingAndRespectsLimit()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0.AddSeconds(30), eventCode: "ord.3"),
         TestRecordFactory.Create(t0.AddSeconds(10), eventCode: "ord.1"),
         TestRecordFactory.Create(t0.AddSeconds(20), eventCode: "ord.2")
      ]);

      clock.Advance(TimeSpan.FromMinutes(1));

      var delivered = new List<string>();
      var target = new CallbackOutboxSink((record, _) =>
      {
         delivered.Add(record.EventCode);
         return ValueTask.CompletedTask;
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         target,
         new EfCoreAuditOutboxRelayOptions { BatchSize = 2, TimeProvider = clock });

      var batch1 = await relay.ProcessBatchAsync();
      var batch2 = await relay.ProcessBatchAsync();
      var batch3 = await relay.ProcessBatchAsync();

      await Assert.That(batch1.Processed).IsEqualTo(2);
      await Assert.That(batch2.Processed).IsEqualTo(1);
      await Assert.That(batch3.Processed).IsEqualTo(0);
      await Assert.That(delivered.SequenceEqual(["ord.1", "ord.2", "ord.3"])).IsTrue();
   }

   [Test]
   public async Task NonCanceledOperationCanceledExceptionFromSinkIsTreatedAsDeliveryFailure()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "oce.timeout"));

      var errors = new List<Exception>();
      var timeoutSink = new CallbackOutboxSink((_, _) => throw new TaskCanceledException("HTTP client timed out."));

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         timeoutSink,
         new EfCoreAuditOutboxRelayOptions
         {
            MaxAttempts = 3,
            TimeProvider = clock,
            OnDeliveryError = errors.Add
         });

      var result = await relay.ProcessBatchAsync(CancellationToken.None);

      await Assert.That(result.Processed).IsEqualTo(0);
      await Assert.That(result.Failed).IsEqualTo(1);
      await Assert.That(result.DeadLettered).IsEqualTo(0);
      await Assert.That(errors.Count).IsEqualTo(1);
      await Assert.That(errors[0]).IsTypeOf<TaskCanceledException>();

      await using var verifyDb = factory.CreateDbContext();
      var row = await verifyDb.Set<AuditOutboxEntity>().SingleAsync();

      await Assert.That(row.AttemptCount).IsEqualTo(1);
      await Assert.That(row.LastError).IsEqualTo("HTTP client timed out.");
   }

   [Test]
   public async Task NonPositiveBatchSizeAndMaxAttemptsClampToOne()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      var t0 = clock.GetUtcNow();

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "clamp.1"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "clamp.2")
      ]);

      clock.Advance(TimeSpan.FromSeconds(5));

      var failingSink = new FlakyOutboxSink { ShouldFail = true };
      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         failingSink,
         new EfCoreAuditOutboxRelayOptions
         {
            BatchSize = 0,
            MaxAttempts = 0,
            TimeProvider = clock
         });

      var result = await relay.ProcessBatchAsync();

      await Assert.That(result.Failed).IsEqualTo(1);
      await Assert.That(result.DeadLettered).IsEqualTo(1);
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(1);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task RequeueDeadLettersReturnsZeroWhenNoneExistOnRelationalStore()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         new FlakyOutboxSink(),
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      await Assert.That(await relay.RequeueDeadLettersAsync()).IsEqualTo(0);
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(0);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task ConstructorValidatesNullArguments()
   {
      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("outbox-ctor-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture))
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(inMemOptions));
      var sink = new FlakyOutboxSink();

      await Assert.That(() => new EfCoreAuditOutboxRelay<TestAuditDbContext>(null!, sink))
         .Throws<ArgumentNullException>();
      await Assert.That(() => new EfCoreAuditOutboxRelay<TestAuditDbContext>(factory, null!))
         .Throws<ArgumentNullException>();
   }
}
