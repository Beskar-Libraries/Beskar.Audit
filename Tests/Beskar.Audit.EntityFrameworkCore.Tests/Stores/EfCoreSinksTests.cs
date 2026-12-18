using System.Globalization;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Stores;

public sealed class EfCoreSinksTests
{
   [Test]
   public async Task ScopedSinkCommitsAtomicallyRollsBackCleanlyAndChainsMultiRecordTransactions()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using (var setup = new TestAuditDbContext(options))
      {
         await setup.Database.EnsureCreatedAsync();
      }

      await using (var db = new TestAuditDbContext(options))
      {
         await Assert.That(() => new EfCoreAuditSink<TestAuditDbContext>(
            db,
            new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
            hasher: null)).Throws<InvalidOperationException>();

         var sink = new EfCoreAuditSink<TestAuditDbContext>(
            db,
            new EfCoreAuditSinkOptions
            {
               AutoSaveChanges = false,
               EnableTransactionalHashChain = true,
               EnableOutbox = true
            },
            hasher);

         await using (var rolledBackTx = await db.Database.BeginTransactionAsync())
         {
            await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "rolled.back"));
            await db.SaveChangesAsync();
            await rolledBackTx.RollbackAsync();
         }

         db.ChangeTracker.Clear();

         await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
         await Assert.That(await db.Set<AuditScopeHeadEntity>().CountAsync()).IsEqualTo(0);
         await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(0);

         await using (var committedTx = await db.Database.BeginTransactionAsync())
         {
            var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "tx.1");
            clock.Advance(TimeSpan.FromSeconds(1));
            var r2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "tx.2");
            clock.Advance(TimeSpan.FromSeconds(1));
            var r3 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "tx.3");

            await sink.WriteAsync(r1);
            await sink.WriteBatchAsync([]);
            await sink.WriteBatchAsync([r2, r3]);

            await db.SaveChangesAsync();
            await committedTx.CommitAsync();
         }

         var autoSink = new EfCoreAuditSink<TestAuditDbContext>(db, autoSaveChanges: true, hasher: hasher);
         clock.Advance(TimeSpan.FromSeconds(1));
         await autoSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "other", scopeId: "o-1", eventCode: "auto.1"));
      }

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(3);
   }

   [Test]
   public async Task FactorySinkSupportsStandardBulkAndCustomInserterWithMultiScopeHashChaining()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      await Assert.That(() => new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher: null)).Throws<InvalidOperationException>();

      var customInserter = new CapturingBulkInserter();
      var bulkSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true,
            BulkInserter = customInserter
         },
         hasher,
         clock);

      await bulkSink.WriteBatchAsync([]);

      var batch1 = Enumerable.Range(1, 4).Select(i =>
      {
         clock.Advance(TimeSpan.FromSeconds(1));
         return TestRecordFactory.Create(
            clock.GetUtcNow(),
            scopeType: "guild",
            scopeId: i % 2 == 0 ? "g-2" : "g-1",
            eventCode: "bulk.b1." + i.ToString(CultureInfo.InvariantCulture));
      }).ToArray();

      await bulkSink.WriteBatchAsync(batch1);

      clock.Advance(TimeSpan.FromSeconds(1));
      await bulkSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-1", eventCode: "bulk.single"));

      await Assert.That(customInserter.CallCount).IsEqualTo(2);
      await Assert.That(customInserter.TotalEntries).IsEqualTo(5);
      await Assert.That(customInserter.TotalOutboxRows).IsEqualTo(5);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var verifyG1 = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));
      var verifyG2 = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-2"));

      await Assert.That(verifyG1.IsValid).IsTrue();
      await Assert.That(verifyG1.VerifiedCount).IsEqualTo(3);
      await Assert.That(verifyG2.IsValid).IsTrue();
      await Assert.That(verifyG2.VerifiedCount).IsEqualTo(2);

      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("factory-inmem-" + Guid.NewGuid().ToString("N"))
         .Options;

      var inMemFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(inMemOptions));
      var standardSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         inMemFactory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true
         },
         hasher,
         clock);

      await standardSink.WriteBatchAsync(batch1);

      await using var checkDb = inMemFactory.CreateDbContext();
      await Assert.That(await checkDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(4);
      await Assert.That(await checkDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(4);
   }
}
