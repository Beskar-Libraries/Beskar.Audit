using System.Globalization;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Stores;

public sealed class EfCoreFactoryAuditSinkTests
{
   [Test]
   public async Task ConcurrentWritersDeterministicScopeHeadConflictRetriesAndProducesContiguousValidChain()
   {
      var clock = new ImmediateDelayTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var plainOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      var plainFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(plainOptions));

      await using (var init = plainFactory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var seedSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         plainFactory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true, UseBulkInsert = false },
         hasher,
         clock);

      await seedSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-race", eventCode: "race.seed"));

      var headReads = 0;
      var bothReadHead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var barrier = new CallbackDbCommandInterceptor
      {
         OnReaderExecutedAsync = async (cmd, ct) =>
         {
            if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("AuditScopeHeadEntity", StringComparison.OrdinalIgnoreCase))
            {
               var count = Interlocked.Increment(ref headReads);

               if (count == 2)
               {
                  bothReadHead.TrySetResult();
               }

               if (count <= 2)
               {
                  await bothReadHead.Task.WaitAsync(ct);
               }
            }
         }
      };

      var racingOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(barrier)
         .Options;

      var racingFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(racingOptions));

      var racingSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         racingFactory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = false,
            MaxConcurrencyRetries = 8
         },
         hasher,
         clock);

      var r1 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: "guild", scopeId: "g-race", eventCode: "race.w1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "g-race", eventCode: "race.w2");

      await Task.WhenAll(
         racingSink.WriteAsync(r1).AsTask(),
         racingSink.WriteAsync(r2).AsTask());

      var reader = new EfCoreAuditReader<TestAuditDbContext>(plainFactory, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-race"));

      await Assert.That(Volatile.Read(ref headReads)).IsGreaterThanOrEqualTo(3);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
      await Assert.That(verification.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(3));
   }

   [Test]
   public async Task ParallelMultiWriterBulkInsertsOnSameScopeProduceContiguousValidHashChain()
   {
      var clock = new ImmediateDelayTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true,
            MaxConcurrencyRetries = 24
         },
         hasher,
         clock);

      const int writerCount = 4;
      const int recordsPerWriter = 3;
      var t0 = clock.GetUtcNow();

      var tasks = Enumerable.Range(0, writerCount).Select(writerIdx => Task.Run(async () =>
      {
         var batch = new AuditRecord[recordsPerWriter];

         for (var j = 0; j < recordsPerWriter; j++)
         {
            batch[j] = TestRecordFactory.Create(
               t0.AddMilliseconds(writerIdx * 100 + j),
               scopeType: "guild",
               scopeId: "g-parallel",
               eventCode: string.Create(CultureInfo.InvariantCulture, $"par.{writerIdx}.{j}"));
         }

         await sink.WriteBatchAsync(batch);
      })).ToArray();

      await Task.WhenAll(tasks);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-parallel"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(writerCount * recordsPerWriter);
      await Assert.That(verification.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(writerCount * recordsPerWriter));

      await using var verifyDb = factory.CreateDbContext();
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(writerCount * recordsPerWriter);
   }

   [Test]
   public async Task RetryExhaustionStopsAtMaxConcurrencyRetriesAndRethrows()
   {
      var clock = new ImmediateDelayTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var alwaysConflict = new FailingBulkInserter(_ => new DbUpdateConcurrencyException("Persistent conflict."));

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            UseBulkInsert = true,
            BulkInserter = alwaysConflict,
            MaxConcurrencyRetries = 3
         },
         timeProvider: clock);

      await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "exhaust.1")))
         .Throws<DbUpdateConcurrencyException>();

      await Assert.That(alwaysConflict.Attempts).IsEqualTo(3);

      await using var verifyDb = factory.CreateDbContext();
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task NonTransientExceptionFailsImmediatelyWithoutRetrying()
   {
      var clock = new ImmediateDelayTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var fatalInserter = new FailingBulkInserter(_ => new InvalidOperationException("Schema mismatch."));

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            UseBulkInsert = true,
            BulkInserter = fatalInserter,
            MaxConcurrencyRetries = 5
         },
         timeProvider: clock);

      await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "fatal.1")))
         .Throws<InvalidOperationException>();

      await Assert.That(fatalInserter.Attempts).IsEqualTo(1);
   }

   [Test]
   public async Task BulkInsertFailureAfterScopeHeadUpdateRollsBackScopeHeadAtomically()
   {
      var clock = new ImmediateDelayTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);

      var seedSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true, UseBulkInsert = true },
         hasher,
         clock);

      await seedSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-atom", eventCode: "atom.seed"));

      string originalHeadHash;
      long originalVersion;

      await using (var inspectDb = factory.CreateDbContext())
      {
         var head = await inspectDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "guild:g-atom");
         originalHeadHash = head.LastHash;
         originalVersion = head.Version;
      }

      var failingBulk = new FailingBulkInserter(_ => new InvalidOperationException("Bulk failure after head save."));
      var failingSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true,
            BulkInserter = failingBulk
         },
         hasher,
         clock);

      await Assert.That(async () => await failingSink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(1),
         scopeType: "guild",
         scopeId: "g-atom",
         eventCode: "atom.fail"))).Throws<InvalidOperationException>();

      await using (var verifyDb = factory.CreateDbContext())
      {
         var headAfter = await verifyDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "guild:g-atom");

         await Assert.That(headAfter.LastSequence).IsEqualTo(1L);
         await Assert.That(headAfter.LastHash).IsEqualTo(originalHeadHash);
         await Assert.That(headAfter.Version).IsEqualTo(originalVersion);
         await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(1);
         await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(0);
      }

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-atom"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task DefaultUseBulkInsertTrueAndFalseBothPersistValidChainsAndOutboxOnSqlite()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);

      var bulkSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true
         },
         hasher,
         clock);

      var standardSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = false
         },
         hasher,
         clock);

      await bulkSink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-both", eventCode: "bulk.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: "guild", scopeId: "g-both", eventCode: "bulk.2")
      ]);

      await standardSink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "g-both", eventCode: "std.3"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), scopeType: "guild", scopeId: "g-both", eventCode: "std.4")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-both"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(4);

      await using var verifyDb = factory.CreateDbContext();
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(4);
   }

   [Test]
   public async Task PreComputedHashesSkipStampingAndLeaveScopeHeadsUntouched()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            UseBulkInsert = true
         },
         hasher,
         clock);

      var preHash = AuditHash.Parse(new string('f', 64), CultureInfo.InvariantCulture);
      var preStamped = TestRecordFactory.Create(
         clock.GetUtcNow(),
         scopeType: "guild",
         scopeId: "g-pre",
         eventCode: "pre.stamped",
         scopeSequence: new AuditSequenceNumber(99),
         previousHash: AuditHash.Genesis,
         hash: preHash);

      await sink.WriteBatchAsync([preStamped]);

      await using (var verifyDb = factory.CreateDbContext())
      {
         var entry = await verifyDb.Set<AuditEntryEntity>().SingleAsync();
         await Assert.That(entry.Hash).IsEqualTo(preHash.Value);
         await Assert.That(entry.ScopeSequence).IsEqualTo(99L);
         await Assert.That(await verifyDb.Set<AuditScopeHeadEntity>().CountAsync()).IsEqualTo(0);
      }

      var unstamped = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(1),
         scopeType: "guild",
         scopeId: "g-pre",
         eventCode: "mixed.unstamped");

      var preStamped2 = TestRecordFactory.Create(
         clock.GetUtcNow().AddSeconds(2),
         scopeType: "guild",
         scopeId: "g-pre",
         eventCode: "mixed.prestamped",
         scopeSequence: new AuditSequenceNumber(100),
         previousHash: preHash,
         hash: AuditHash.Parse(new string('e', 64), CultureInfo.InvariantCulture));

      await sink.WriteBatchAsync([preStamped2, unstamped]);

      await using var checkDb = factory.CreateDbContext();
      var head = await checkDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "guild:g-pre");
      var savedUnstamped = await checkDb.Set<AuditEntryEntity>().SingleAsync(e => e.EventCode == "mixed.unstamped");
      var savedPre2 = await checkDb.Set<AuditEntryEntity>().SingleAsync(e => e.EventCode == "mixed.prestamped");

      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(savedUnstamped.ScopeSequence).IsEqualTo(1L);
      await Assert.That(savedPre2.ScopeSequence).IsEqualTo(100L);
   }

   [Test]
   public async Task WriteBatchWithNullElementThrowsArgumentNullExceptionWithoutPersistingAnyRow()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);
      var valid = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "valid.before.null");

      await Assert.That(async () => await sink.WriteBatchAsync([valid, null!]))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteAsync(null!))
         .Throws<ArgumentNullException>();

      await using var verifyDb = factory.CreateDbContext();
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
   }

   private static async ValueTask<IDbContextFactory<TestAuditDbContext>> CreateFactoryAsync(SqliteConnection connection)
   {
      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using var init = factory.CreateDbContext();
      await init.Database.EnsureCreatedAsync();

      return factory;
   }
}
