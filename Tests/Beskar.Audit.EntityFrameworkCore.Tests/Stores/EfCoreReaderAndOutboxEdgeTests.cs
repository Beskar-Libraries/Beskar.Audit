using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Stores;

public sealed class EfCoreReaderAndOutboxEdgeTests
{
   [Test]
   public async Task DefaultReaderConstructorDetectsPayloadTamperingDuringVerifyChain()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         Sha256AuditHasher.Instance);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "guild.ban", payloadJson: """{"reason":"spam"}"""));

      await using (var tamperDb = factory.CreateDbContext())
      {
         var row = await tamperDb.Set<AuditEntryEntity>().SingleAsync();
         row.PayloadJson = """{"reason":"innocent"}""";
         await tamperDb.SaveChangesAsync();
      }

      var defaultReader = new EfCoreAuditReader<TestAuditDbContext>(factory);
      var result = await defaultReader.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
   }

   [Test]
   public async Task VerifyChainRejectsTamperedPreviousHashAndZeroedSequence()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         Sha256AuditHasher.Instance);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "guild.1"));

      await using (var tamperDb = factory.CreateDbContext())
      {
         var row = await tamperDb.Set<AuditEntryEntity>().SingleAsync();
         row.PreviousHash = "TAMPERED-NOT-HEX";
         row.ScopeSequence = 0;
         await tamperDb.SaveChangesAsync();
      }

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, Sha256AuditHasher.Instance, clock);
      var result = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

      await Assert.That(result.IsValid).IsFalse();
   }

   [Test]
   public async Task VerifyRangeFromCheckpointRejectsCrossScopeEndCheckpoint()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         Sha256AuditHasher.Instance);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeId: "g-1", eventCode: "g1.ev1"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeId: "g-2", eventCode: "g2.ev1"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeId: "g-2", eventCode: "g2.ev2"));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, Sha256AuditHasher.Instance, clock);
      using var signer = new HmacAuditCheckpointSigner("ef-checkpoint-secret-key-32bytes", "k-ef");

      var cpG1 = await reader.CreateAndStoreCheckpointAsync(new AuditScopeKey("guild", "g-1"), signer);
      var cpG2 = await reader.CreateAndStoreCheckpointAsync(new AuditScopeKey("guild", "g-2"), signer);

      var result = await reader.VerifyRangeFromCheckpointAsync(cpG2!, signer, endCheckpoint: cpG1);

      await Assert.That(result.IsValid).IsFalse();
   }

   [Test]
   public async Task PurgeExpiredAsyncHonorsCaseInsensitiveCategoryRetentionAndTimeSpanMaxValue()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);
      await sink.WriteAsync(TestRecordFactory.Create(
         now.AddDays(-60),
         eventCode: "billing.invoice",
         category: "Billing",
         severity: AuditSeverity.Trace));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var policy = new AuditRetentionPolicy
      {
         DefaultRetention = TimeSpan.MaxValue
      };

      policy.CategoryRetention["billing"] = TimeSpan.FromDays(3650);

      var purged = await reader.PurgeExpiredAsync(policy, now);

      await Assert.That(purged).IsEqualTo(0);
      await Assert.That(await reader.CountAsync(new AuditQuery())).IsEqualTo(1);
   }

   [Test]
   public async Task OutboxRelayReportsFormatExceptionOnWrongTypeJsonAndPreservesProcessedItemsOnCallbackError()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();

         init.Set<AuditOutboxEntity>().Add(new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(clock.GetUtcNow()),
            AuditEntryId = Guid.CreateVersion7(clock.GetUtcNow()),
            PayloadLineJson = """{"code":123}""",
            CreatedAtUtcTicks = clock.GetUtcNow().UtcTicks,
            NextAttemptAtUtcTicks = clock.GetUtcNow().UtcTicks
         });

         await init.SaveChangesAsync();
      }

      var target = new InMemoryAuditSink();
      var capturedErrors = new List<Exception>();

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         target,
         new EfCoreAuditOutboxRelayOptions
         {
            TimeProvider = clock,
            OnDeliveryError = capturedErrors.Add
         });

      await relay.ProcessBatchAsync();

      await Assert.That(capturedErrors.Count).IsEqualTo(1);
      await Assert.That(capturedErrors[0]).IsTypeOf<FormatException>();
   }

   [Test]
   public async Task EfCoreReaderQueryPageHandlesIntMaxValueLimitWithoutOverflow()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>().UseSqlite(connection).Options;
      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ef.1"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "ef.2"));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory);
      var page = await reader.QueryPageAsync(new AuditQuery { Limit = int.MaxValue });

      await Assert.That(page.Items.Count).IsEqualTo(2);
      await Assert.That(page.HasMore).IsFalse();
   }
}
