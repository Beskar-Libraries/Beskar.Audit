using System.Data;
using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Bulk;

public sealed class ParameterizedSqlBulkInserterTests
{
   [Test]
   public async Task DefaultLimitSplitsMoreThanFortyEntriesIntoMultipleInsertStatements()
   {
      var clock = new DeterministicTimeProvider();
      await using var rawConnection = new SqliteConnection("DataSource=:memory:");
      await rawConnection.OpenAsync();
      await using var inspecting = new InspectingDbConnection(rawConnection);

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(inspecting)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();
      inspecting.ClearCommands();

      var entries = CreateEntries(clock, 50);

      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows: null);

      var inserts = inspecting.Commands
         .Where(static c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal))
         .ToArray();

      await Assert.That(inserts.Length).IsEqualTo(2);
      await Assert.That(inserts[0].ParameterCount).IsEqualTo(40 * 22);
      await Assert.That(inserts[1].ParameterCount).IsEqualTo(10 * 22);
      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(50);
   }

   [Test]
   public async Task LargeSingleStatementExceedingCachedParameterNamesUsesFallbackNaming()
   {
      var clock = new DeterministicTimeProvider();
      await using var rawConnection = new SqliteConnection("DataSource=:memory:");
      await rawConnection.OpenAsync();
      await using var inspecting = new InspectingDbConnection(rawConnection);

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(inspecting)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();
      inspecting.ClearCommands();

      var entries = CreateEntries(clock, 50);
      var largeInserter = new ParameterizedSqlBulkInserter(maxParametersPerStatement: 2000);

      await largeInserter.BulkInsertAsync(db, entries, outboxRows: null);

      var insert = inspecting.Commands
         .Single(static c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal));

      await Assert.That(insert.ParameterCount).IsEqualTo(1100);
      await Assert.That(insert.ParameterNames.Any(static n => n.EndsWith("p1024", StringComparison.Ordinal))).IsTrue();
      await Assert.That(insert.ParameterNames.Any(static n => n.EndsWith("p1099", StringComparison.Ordinal))).IsTrue();
      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(50);
   }

   [Test]
   [Arguments(-10)]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(21)]
   public async Task MaxParametersBelowEntryColumnCountClampsToTwentyTwo(int requestedLimit)
   {
      var inserter = new ParameterizedSqlBulkInserter(requestedLimit);

      await Assert.That(inserter.MaxParametersPerStatement).IsEqualTo(22);
   }

   [Test]
   public async Task ClosedConnectionIsOpenedForBulkInsertAndReClosedInFinally()
   {
      var clock = new DeterministicTimeProvider();
      await using var sharedDb = await SharedSqliteDatabase.CreateAsync();

      var initOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(sharedDb.ConnectionString)
         .Options;

      await using (var initDb = new TestAuditDbContext(initOptions))
      {
         await initDb.Database.EnsureCreatedAsync();
      }

      await using var closedConn = new SqliteConnection(sharedDb.ConnectionString);
      await Assert.That(closedConn.State).IsEqualTo(ConnectionState.Closed);

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(closedConn)
         .Options;

      await using var db = new TestAuditDbContext(options);
      var entries = CreateEntries(clock, 2);

      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows: null);

      await Assert.That(closedConn.State).IsEqualTo(ConnectionState.Closed);

      await using var verifyDb = new TestAuditDbContext(initOptions);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task ActiveTransactionEnlistsBulkInsertAndRollsBackAllRowsOnRollback()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var entries = CreateEntries(clock, 3);
      var outboxRows = CreateOutboxRows(clock, entries);

      await using (var tx = await db.Database.BeginTransactionAsync())
      {
         await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows);
         await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(3);
         await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(3);

         await tx.RollbackAsync();
      }

      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
      await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task CustomTableNamesColumnNamesAndSchemaMappingInsertAndReadBackCleanly()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var customOptions = new DbContextOptionsBuilder<CustomColumnAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using (var db = new CustomColumnAuditDbContext(customOptions))
      {
         await db.Database.EnsureCreatedAsync();

         var record = TestRecordFactory.Create(
            t0,
            eventCode: "custom.col.ev",
            payloadJson: """{"custom":true}""",
            userAgent: "CustomAgent/1");

         var entry = AuditEntryEntity.FromRecord(record);
         var outbox = new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(t0),
            AuditEntryId = entry.Id,
            PayloadLineJson = """{"code":"custom.col.ev"}""",
            CreatedAtUtcTicks = t0.UtcTicks,
            NextAttemptAtUtcTicks = t0.UtcTicks,
            DeadLettered = true
         };

         await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, [entry], [outbox]);

         var readEntry = await db.Set<AuditEntryEntity>().AsNoTracking().SingleAsync();
         var readOutbox = await db.Set<AuditOutboxEntity>().AsNoTracking().SingleAsync();

         await Assert.That(readEntry.Id).IsEqualTo(entry.Id);
         await Assert.That(readEntry.EventCode).IsEqualTo("custom.col.ev");
         await Assert.That(readEntry.PayloadJson).IsEqualTo("""{"custom":true}""");
         await Assert.That(readEntry.UserAgent).IsEqualTo("CustomAgent/1");
         await Assert.That(readOutbox.Id).IsEqualTo(outbox.Id);
         await Assert.That(readOutbox.PayloadLineJson).IsEqualTo("""{"code":"custom.col.ev"}""");
         await Assert.That(readOutbox.DeadLettered).IsTrue();
      }

      var schemaOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .ReplaceService<IModelCacheKeyFactory, TestModelCacheKeyFactory>()
         .Options;

      await using var schemaDb = new TestAuditDbContext(
         schemaOptions,
         o =>
         {
            o.Schema = "audit_sch";
            o.EntriesTableName = "entries_tbl";
         },
         modelCacheKey: "bulk-schema-resolve");

      var sql = schemaDb.GetService<ISqlGenerationHelper>();
      var mapping = EfCoreBulkTableMapping.Resolve(
         schemaDb,
         sql,
         typeof(AuditEntryEntity),
         [nameof(AuditEntryEntity.Id), nameof(AuditEntryEntity.EventCode)]);

      await Assert.That(mapping.TableName).IsEqualTo("entries_tbl");
      await Assert.That(mapping.Schema).IsEqualTo("audit_sch");
      await Assert.That(mapping.QualifiedTableName).Contains("entries_tbl");
      await Assert.That(mapping.DelimitedColumns.Length).IsEqualTo(2);
   }

   [Test]
   public async Task FullReadBackVerifiesAllTwentyTwoEntryColumnsAndAllNineOutboxColumnsForPopulatedAndNullRows()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();
      var opId = AuditOperationId.NewId(t0);
      var prevHash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);
      var hash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var fullEntry = new AuditEntryEntity
      {
         Id = Guid.CreateVersion7(t0),
         OccurredAtUtcTicks = t0.UtcTicks,
         ScopeSequence = 42L,
         EventCode = "full.columns",
         EventVersion = 3,
         Category = "security",
         Severity = (byte)AuditSeverity.Security,
         ScopeType = "tenant",
         ScopeId = "t-full",
         ActorId = "actor-1",
         TargetId = "target-1",
         SubjectId = "subject-1",
         Message = "All 22 columns populated",
         PayloadJson = """{"amount":100}""",
         ExtraJson = """{"env":"prod"}""",
         TraceId = "trace-xyz",
         CorrelationId = "corr-xyz",
         OperationId = opId.Value,
         ClientIp = "198.51.100.77",
         UserAgent = "BeskarBulk/11",
         PreviousHash = prevHash.Value,
         Hash = hash.Value
      };

      var minimalEntry = new AuditEntryEntity
      {
         Id = Guid.CreateVersion7(t0.AddSeconds(1)),
         OccurredAtUtcTicks = t0.AddSeconds(1).UtcTicks,
         ScopeSequence = 0L,
         EventCode = "null.columns",
         EventVersion = 1,
         Category = "ops",
         Severity = (byte)AuditSeverity.Trace,
         ScopeType = null,
         ScopeId = null,
         ActorId = null,
         TargetId = null,
         SubjectId = null,
         Message = null,
         PayloadJson = "{}",
         ExtraJson = null,
         TraceId = null,
         CorrelationId = null,
         OperationId = null,
         ClientIp = null,
         UserAgent = null,
         PreviousHash = null,
         Hash = null
      };

      var fullOutbox = new AuditOutboxEntity
      {
         Id = Guid.CreateVersion7(t0),
         AuditEntryId = fullEntry.Id,
         PayloadLineJson = """{"code":"full.columns"}""",
         CreatedAtUtcTicks = t0.UtcTicks,
         NextAttemptAtUtcTicks = t0.AddSeconds(30).UtcTicks,
         AttemptCount = 4,
         LastError = "Transient timeout",
         ProcessedAtUtcTicks = t0.AddSeconds(60).UtcTicks,
         DeadLettered = true
      };

      var minimalOutbox = new AuditOutboxEntity
      {
         Id = Guid.CreateVersion7(t0.AddSeconds(1)),
         AuditEntryId = minimalEntry.Id,
         PayloadLineJson = """{"code":"null.columns"}""",
         CreatedAtUtcTicks = t0.AddSeconds(1).UtcTicks,
         NextAttemptAtUtcTicks = t0.AddSeconds(1).UtcTicks,
         AttemptCount = 0,
         LastError = null,
         ProcessedAtUtcTicks = null,
         DeadLettered = false
      };

      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(
         db,
         [fullEntry, minimalEntry],
         [fullOutbox, minimalOutbox]);

      var readFullEntry = await db.Set<AuditEntryEntity>().AsNoTracking().SingleAsync(e => e.Id == fullEntry.Id);

      await Assert.That(readFullEntry.OccurredAtUtcTicks).IsEqualTo(fullEntry.OccurredAtUtcTicks);
      await Assert.That(readFullEntry.ScopeSequence).IsEqualTo(42L);
      await Assert.That(readFullEntry.EventCode).IsEqualTo("full.columns");
      await Assert.That(readFullEntry.EventVersion).IsEqualTo(3);
      await Assert.That(readFullEntry.Category).IsEqualTo("security");
      await Assert.That(readFullEntry.Severity).IsEqualTo((byte)AuditSeverity.Security);
      await Assert.That(readFullEntry.ScopeType).IsEqualTo("tenant");
      await Assert.That(readFullEntry.ScopeId).IsEqualTo("t-full");
      await Assert.That(readFullEntry.ActorId).IsEqualTo("actor-1");
      await Assert.That(readFullEntry.TargetId).IsEqualTo("target-1");
      await Assert.That(readFullEntry.SubjectId).IsEqualTo("subject-1");
      await Assert.That(readFullEntry.Message).IsEqualTo("All 22 columns populated");
      await Assert.That(readFullEntry.PayloadJson).IsEqualTo("""{"amount":100}""");
      await Assert.That(readFullEntry.ExtraJson).IsEqualTo("""{"env":"prod"}""");
      await Assert.That(readFullEntry.TraceId).IsEqualTo("trace-xyz");
      await Assert.That(readFullEntry.CorrelationId).IsEqualTo("corr-xyz");
      await Assert.That(readFullEntry.OperationId).IsEqualTo(opId.Value);
      await Assert.That(readFullEntry.ClientIp).IsEqualTo("198.51.100.77");
      await Assert.That(readFullEntry.UserAgent).IsEqualTo("BeskarBulk/11");
      await Assert.That(readFullEntry.PreviousHash).IsEqualTo(prevHash.Value);
      await Assert.That(readFullEntry.Hash).IsEqualTo(hash.Value);

      var readMinEntry = await db.Set<AuditEntryEntity>().AsNoTracking().SingleAsync(e => e.Id == minimalEntry.Id);

      await Assert.That(readMinEntry.ScopeType).IsNull();
      await Assert.That(readMinEntry.ScopeId).IsNull();
      await Assert.That(readMinEntry.ActorId).IsNull();
      await Assert.That(readMinEntry.TargetId).IsNull();
      await Assert.That(readMinEntry.SubjectId).IsNull();
      await Assert.That(readMinEntry.Message).IsNull();
      await Assert.That(readMinEntry.ExtraJson).IsNull();
      await Assert.That(readMinEntry.TraceId).IsNull();
      await Assert.That(readMinEntry.CorrelationId).IsNull();
      await Assert.That(readMinEntry.OperationId).IsNull();
      await Assert.That(readMinEntry.ClientIp).IsNull();
      await Assert.That(readMinEntry.UserAgent).IsNull();
      await Assert.That(readMinEntry.PreviousHash).IsNull();
      await Assert.That(readMinEntry.Hash).IsNull();

      var readFullOutbox = await db.Set<AuditOutboxEntity>().AsNoTracking().SingleAsync(o => o.Id == fullOutbox.Id);

      await Assert.That(readFullOutbox.AuditEntryId).IsEqualTo(fullEntry.Id);
      await Assert.That(readFullOutbox.PayloadLineJson).IsEqualTo(fullOutbox.PayloadLineJson);
      await Assert.That(readFullOutbox.CreatedAtUtcTicks).IsEqualTo(fullOutbox.CreatedAtUtcTicks);
      await Assert.That(readFullOutbox.NextAttemptAtUtcTicks).IsEqualTo(fullOutbox.NextAttemptAtUtcTicks);
      await Assert.That(readFullOutbox.AttemptCount).IsEqualTo(4);
      await Assert.That(readFullOutbox.LastError).IsEqualTo("Transient timeout");
      await Assert.That(readFullOutbox.ProcessedAtUtcTicks).IsEqualTo(fullOutbox.ProcessedAtUtcTicks);
      await Assert.That(readFullOutbox.DeadLettered).IsTrue();

      var readMinOutbox = await db.Set<AuditOutboxEntity>().AsNoTracking().SingleAsync(o => o.Id == minimalOutbox.Id);

      await Assert.That(readMinOutbox.AuditEntryId).IsEqualTo(minimalEntry.Id);
      await Assert.That(readMinOutbox.AttemptCount).IsEqualTo(0);
      await Assert.That(readMinOutbox.LastError).IsNull();
      await Assert.That(readMinOutbox.ProcessedAtUtcTicks).IsNull();
      await Assert.That(readMinOutbox.DeadLettered).IsFalse();
   }

   [Test]
   public async Task CommandTimeoutPropagatesToBothEntryAndOutboxBulkCommands()
   {
      var clock = new DeterministicTimeProvider();
      await using var rawConnection = new SqliteConnection("DataSource=:memory:");
      await rawConnection.OpenAsync();
      await using var inspecting = new InspectingDbConnection(rawConnection);

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(inspecting)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();
      db.Database.SetCommandTimeout(73);
      inspecting.ClearCommands();

      var entries = CreateEntries(clock, 1);
      var outboxRows = CreateOutboxRows(clock, entries);

      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows);

      var inserts = inspecting.Commands
         .Where(static c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal))
         .ToArray();

      await Assert.That(inserts.Length).IsEqualTo(2);
      await Assert.That(inserts[0].CommandTimeout).IsEqualTo(73);
      await Assert.That(inserts[1].CommandTimeout).IsEqualTo(73);
   }

   [Test]
   public async Task EntriesOnlyAndOutboxOnlyCallsExecuteOnlyRelevantInserts()
   {
      var clock = new DeterministicTimeProvider();
      await using var rawConnection = new SqliteConnection("DataSource=:memory:");
      await rawConnection.OpenAsync();
      await using var inspecting = new InspectingDbConnection(rawConnection);

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(inspecting)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var entries = CreateEntries(clock, 2);
      var outboxRows = CreateOutboxRows(clock, entries);

      inspecting.ClearCommands();
      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, entries, outboxRows: []);

      var entriesOnlyCommands = inspecting.Commands
         .Where(static c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal))
         .ToArray();

      await Assert.That(entriesOnlyCommands.Length).IsEqualTo(1);
      await Assert.That(entriesOnlyCommands[0].CommandText).Contains("AuditEntryEntity");

      inspecting.ClearCommands();
      await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, [], outboxRows);

      var outboxOnlyCommands = inspecting.Commands
         .Where(static c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal))
         .ToArray();

      await Assert.That(outboxOnlyCommands.Length).IsEqualTo(1);
      await Assert.That(outboxOnlyCommands[0].CommandText).Contains("AuditOutboxEntity");
      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task BulkInsertNullArgumentsThrowArgumentNullException()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);

      await Assert.That(async () => await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(null!, [], null))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await ParameterizedSqlBulkInserter.Instance.BulkInsertAsync(db, null!, null))
         .Throws<ArgumentNullException>();
   }

   private static List<AuditEntryEntity> CreateEntries(DeterministicTimeProvider clock, int count)
   {
      var list = new List<AuditEntryEntity>(count);

      for (var i = 0; i < count; i++)
      {
         clock.Advance(TimeSpan.FromMilliseconds(10));
         var rec = TestRecordFactory.Create(
            clock.GetUtcNow(),
            eventCode: string.Create(CultureInfo.InvariantCulture, $"bulk.item.{i}"));

         list.Add(AuditEntryEntity.FromRecord(rec));
      }

      return list;
   }

   private static List<AuditOutboxEntity> CreateOutboxRows(
      DeterministicTimeProvider clock,
      IReadOnlyList<AuditEntryEntity> entries)
   {
      var list = new List<AuditOutboxEntity>(entries.Count);

      for (var i = 0; i < entries.Count; i++)
      {
         var now = clock.GetUtcNow().AddMilliseconds(i);

         list.Add(new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(now),
            AuditEntryId = entries[i].Id,
            PayloadLineJson = """{"code":"bulk.outbox"}""",
            CreatedAtUtcTicks = now.UtcTicks,
            NextAttemptAtUtcTicks = now.UtcTicks
         });
      }

      return list;
   }
}
