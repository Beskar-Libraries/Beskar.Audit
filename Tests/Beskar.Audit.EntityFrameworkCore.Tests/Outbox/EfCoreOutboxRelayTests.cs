using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Outbox;

public sealed class EfCoreOutboxRelayTests
{
   [Test]
   public async Task OutboxRelayDeliversBacksOffDeadLettersAndRequeuesOnSqliteAndInMemory()
   {
      var clock = new DeterministicTimeProvider();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var sqliteFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(sqliteOptions));

      await using (var init = sqliteFactory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         sqliteFactory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "outbox.good"));

      await using (var corruptDb = sqliteFactory.CreateDbContext())
      {
         corruptDb.Set<AuditOutboxEntity>().Add(new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(clock.GetUtcNow().AddSeconds(1)),
            AuditEntryId = Guid.CreateVersion7(clock.GetUtcNow().AddSeconds(1)),
            PayloadLineJson = "{not-valid-json",
            CreatedAtUtcTicks = clock.GetUtcNow().AddSeconds(1).UtcTicks,
            NextAttemptAtUtcTicks = clock.GetUtcNow().UtcTicks
         });

         await corruptDb.SaveChangesAsync();
      }

      var target = new FlakyOutboxSink { ShouldFail = true };
      var errors = new List<Exception>();

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         sqliteFactory,
         target,
         new EfCoreAuditOutboxRelayOptions
         {
            BatchSize = 10,
            MaxAttempts = 2,
            BaseRetryDelay = TimeSpan.FromSeconds(5),
            MaxRetryDelay = TimeSpan.FromSeconds(30),
            TimeProvider = clock,
            OnDeliveryError = errors.Add
         });

      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(2);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(0);

      var attempt1 = await relay.ProcessBatchAsync();
      await Assert.That(attempt1.Processed).IsEqualTo(0);
      await Assert.That(attempt1.Failed).IsEqualTo(2);
      await Assert.That(attempt1.DeadLettered).IsEqualTo(0);

      var premature = await relay.ProcessBatchAsync();
      await Assert.That(premature.Processed).IsEqualTo(0);
      await Assert.That(premature.Failed).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(6));

      var attempt2 = await relay.ProcessBatchAsync();
      await Assert.That(attempt2.DeadLettered).IsEqualTo(2);
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(0);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(2);

      var requeued = await relay.RequeueDeadLettersAsync();
      await Assert.That(requeued).IsEqualTo(2);
      await Assert.That(await relay.GetDeadLetterCountAsync()).IsEqualTo(0);
      await Assert.That(await relay.GetPendingCountAsync()).IsEqualTo(2);

      target.ShouldFail = false;

      var recovery = await relay.ProcessBatchAsync();
      await Assert.That(recovery.Processed).IsEqualTo(1);
      await Assert.That(recovery.Failed).IsEqualTo(1);
      await Assert.That(target.Delivered.Count).IsEqualTo(1);
      await Assert.That(target.Delivered[0].EventCode).IsEqualTo("outbox.good");
      await Assert.That(errors.Count).IsEqualTo(5);

      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("outbox-inmem-" + Guid.NewGuid().ToString("N"))
         .Options;

      var inMemFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(inMemOptions));
      var inMemSink = new EfCoreFactoryAuditSink<TestAuditDbContext>(inMemFactory, new EfCoreAuditSinkOptions { EnableOutbox = true });
      await inMemSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "outbox.inmem"));

      var inMemTarget = new FlakyOutboxSink { ShouldFail = true };
      var inMemRelay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         inMemFactory,
         inMemTarget,
         new EfCoreAuditOutboxRelayOptions
         {
            MaxAttempts = 1,
            TimeProvider = clock
         });

      await inMemRelay.ProcessBatchAsync();
      await Assert.That(await inMemRelay.GetDeadLetterCountAsync()).IsEqualTo(1);
      await Assert.That(await inMemRelay.RequeueDeadLettersAsync()).IsEqualTo(1);
      await Assert.That(await inMemRelay.RequeueDeadLettersAsync()).IsEqualTo(0);
   }
}
