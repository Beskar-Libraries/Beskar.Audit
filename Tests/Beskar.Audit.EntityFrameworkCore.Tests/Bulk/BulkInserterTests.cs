using System.Globalization;
using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Bulk;

public sealed class BulkInserterTests
{
   [Test]
   public async Task ParameterizedSqlBulkInserterChunksEntriesAndOutboxOnSqliteAndFallsBackOnInMemory()
   {
      var clock = new DeterministicTimeProvider();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var sqliteOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using (var db = new TestAuditDbContext(sqliteOptions))
      {
         await db.Database.EnsureCreatedAsync();

         var entries = new List<AuditEntryEntity>();
         var outboxRows = new List<AuditOutboxEntity>();

         for (var i = 0; i < 5; i++)
         {
            clock.Advance(TimeSpan.FromSeconds(1));
            var rec = TestRecordFactory.Create(
               clock.GetUtcNow(),
               eventCode: "bulk.ev." + i.ToString(CultureInfo.InvariantCulture),
               subjectId: "sub-" + i.ToString(CultureInfo.InvariantCulture));

            var entity = AuditEntryEntity.FromRecord(rec);
            entries.Add(entity);
            outboxRows.Add(new AuditOutboxEntity
            {
               Id = Guid.CreateVersion7(rec.OccurredAtUtc),
               AuditEntryId = entity.Id,
               PayloadLineJson = """{"ok":true}""",
               CreatedAtUtcTicks = rec.OccurredAtUtc.UtcTicks,
               NextAttemptAtUtcTicks = rec.OccurredAtUtc.UtcTicks
            });
         }

         var chunkedInserter = new ParameterizedSqlBulkInserter(maxParametersPerStatement: 44);
         await Assert.That(chunkedInserter.MaxParametersPerStatement).IsEqualTo(44);

         await chunkedInserter.BulkInsertAsync(db, [], null);
         await chunkedInserter.BulkInsertAsync(db, entries, outboxRows);

         await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(5);
         await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(5);
      }

      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("bulk-inmem-" + Guid.NewGuid().ToString("N"))
         .Options;

      await using (var inMemDb = new TestAuditDbContext(inMemOptions))
      {
         var rec = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "inmem.ev");
         var entry = AuditEntryEntity.FromRecord(rec);
         var outbox = new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(rec.OccurredAtUtc),
            AuditEntryId = entry.Id,
            PayloadLineJson = "{}",
            CreatedAtUtcTicks = rec.OccurredAtUtc.UtcTicks,
            NextAttemptAtUtcTicks = rec.OccurredAtUtc.UtcTicks
         };

         await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(inMemDb, [entry], [outbox]);
         await inMemDb.SaveChangesAsync();

         await Assert.That(await inMemDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(1);
         await Assert.That(await inMemDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(1);
      }

      var unmappedOptions = new DbContextOptionsBuilder<EmptyUnmappedDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var unmappedDb = new EmptyUnmappedDbContext(unmappedOptions);
      var single = AuditEntryEntity.FromRecord(TestRecordFactory.Create(clock.GetUtcNow()));

      await Assert.That(async () => await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(unmappedDb, [single], null))
         .Throws<InvalidOperationException>();
   }
}
