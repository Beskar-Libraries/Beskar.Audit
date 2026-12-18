using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Stores;

public sealed class EfCoreReaderTests
{
   [Test]
   public async Task ReaderQueriesAllFiltersPagesWithCursorsAndVerifiesCheckpointsAndDeltaRanges()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("checkpoint-signing-secret-key-32bytes", "k-ef");
      using var wrongSigner = new HmacAuditCheckpointSigner("different-signing-secret-key-32bytes", "k-ef");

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

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      var t0 = clock.GetUtcNow();
      var opId = AuditOperationId.NewId(t0);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(
            t0,
            eventCode: "guild.kick",
            category: "moderation",
            severity: AuditSeverity.Warning,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-mod",
            targetId: "u-bad",
            subjectId: "sub-bad",
            message: "Kicked spammer",
            payloadJson: """{"reason":"spam"}""",
            extraJson: """{"ticket":"T-9"}""",
            operationId: opId),
         TestRecordFactory.Create(
            t0,
            eventCode: "guild.ban",
            category: "security",
            severity: AuditSeverity.Security,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-mod",
            targetId: "u-bad",
            subjectId: "sub-bad",
            message: "Banned raid",
            correlationId: opId.Value.ToString("N"),
            operationId: opId),
         TestRecordFactory.Create(
            t0.AddSeconds(5),
            eventCode: "guild.note",
            category: "moderation",
            severity: AuditSeverity.Info,
            scopeType: "guild",
            scopeId: "g-1",
            actorId: "u-helper",
            targetId: "u-other")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);

      var filtered = await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-mod",
         TargetId = "u-bad",
         SubjectId = "sub-bad",
         Category = "moderation",
         OperationId = opId,
         MinSeverity = AuditSeverity.Warning,
         FromUtc = t0,
         ToUtc = t0.AddSeconds(2),
         EventCodes = ["guild.kick"],
         SearchText = "T-9"
      });

      await Assert.That(filtered.Items.Count).IsEqualTo(1);
      await Assert.That(filtered.Items[0].EventCode).IsEqualTo("guild.kick");
      await Assert.That(await reader.CountAsync(new AuditQuery { OperationId = opId })).IsEqualTo(2);

      var page1 = await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Limit = 1
      });

      var page2 = await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Cursor = page1.NextCursor,
         Limit = 1
      });

      var page3 = await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Ascending,
         Cursor = page2.NextCursor,
         Limit = 2
      });

      await Assert.That(page1.HasMore).IsTrue();
      await Assert.That(page2.HasMore).IsTrue();
      await Assert.That(page3.HasMore).IsFalse();
      await Assert.That(page1.Items[0].Id).IsNotEqualTo(page2.Items[0].Id);
      await Assert.That(page2.Items[0].Id).IsNotEqualTo(page3.Items[0].Id);

      var descPage = await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         SortDirection = AuditSortDirection.Descending,
         Offset = 1,
         Limit = 2
      });

      await Assert.That(descPage.Items.Count).IsEqualTo(2);

      var scope = new AuditScopeKey("guild", "g-1");
      var cp1 = await reader.CreateAndStoreCheckpointAsync(scope, signer);
      await Assert.That(cp1).IsNotNull();
      await Assert.That(cp1!.UpToSequence).IsEqualTo(new AuditSequenceNumber(3));

      await sink.WriteAsync(TestRecordFactory.Create(t0.AddSeconds(10), eventCode: "guild.after.cp", scopeType: "guild", scopeId: "g-1"));

      var deltaVerify = await reader.VerifyRangeFromCheckpointAsync(cp1, signer);
      await Assert.That(deltaVerify.IsValid).IsTrue();
      await Assert.That(deltaVerify.VerifiedCount).IsEqualTo(1);
      await Assert.That(deltaVerify.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));

      var badSigDelta = await reader.VerifyRangeFromCheckpointAsync(cp1, wrongSigner);
      await Assert.That(badSigDelta.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);

      var latestVerify = await reader.VerifyChainWithLatestCheckpointAsync(scope, signer);
      await Assert.That(latestVerify.IsValid).IsTrue();
      await Assert.That(latestVerify.VerifiedCount).IsEqualTo(4);

      await using (var clearHeadsDb = factory.CreateDbContext())
      {
         await clearHeadsDb.Set<AuditScopeHeadEntity>().ExecuteDeleteAsync();
      }

      var cp2 = await reader.CreateAndStoreCheckpointAsync(scope, signer);
      await Assert.That(cp2).IsNotNull();
      await Assert.That(cp2!.UpToSequence).IsEqualTo(new AuditSequenceNumber(4));

      var allCheckpoints = new List<AuditSequenceNumber>();

      await foreach (var cp in reader.GetCheckpointsAsync(scope))
      {
         allCheckpoints.Add(cp.UpToSequence);
      }

      await Assert.That(allCheckpoints.SequenceEqual([new AuditSequenceNumber(3), new AuditSequenceNumber(4)])).IsTrue();

      var latestCp = await reader.GetLatestCheckpointAsync(scope);
      await Assert.That(latestCp!.UpToSequence).IsEqualTo(new AuditSequenceNumber(4));
      await Assert.That(await reader.CreateAndStoreCheckpointAsync(new AuditScopeKey("guild", "empty"), signer)).IsNull();

      var defaultHasherReader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher: null, clock);
      var defaultCp = await defaultHasherReader.CreateAndStoreCheckpointAsync(scope, signer);
      await Assert.That(defaultCp).IsNotNull();

      var defaultDeltaVerify = await defaultHasherReader.VerifyRangeFromCheckpointAsync(cp1, signer);
      await Assert.That(defaultDeltaVerify.IsValid).IsTrue();
      await Assert.That(defaultDeltaVerify.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task PurgeExpiredHonorsCategoriesSeveritiesAndAllLegalHoldFormsOnSqliteAndInMemory()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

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

      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("purge-inmem-" + Guid.NewGuid().ToString("N"))
         .Options;

      var inMemFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(inMemOptions));

      AuditRecord[] seedRecords =
      [
         TestRecordFactory.Create(t0, eventCode: "ev.expire.info", category: "general", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1"),
         TestRecordFactory.Create(t0, eventCode: "ev.keep.security", category: "general", severity: AuditSeverity.Security, scopeType: "guild", scopeId: "g-1"),
         TestRecordFactory.Create(t0, eventCode: "ev.keep.billing", category: "billing", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-1"),
         TestRecordFactory.Create(t0, eventCode: "ev.hold.scoped", category: "general", severity: AuditSeverity.Info, scopeType: "guild", scopeId: "g-held"),
         TestRecordFactory.Create(t0, eventCode: "ev.hold.untyped", category: "general", severity: AuditSeverity.Info, scopeType: null, scopeId: "untyped-held"),
         TestRecordFactory.Create(t0, eventCode: "ev.hold.global", category: "general", severity: AuditSeverity.Info, scopeType: null, scopeId: null)
      ];

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(1) };
      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
      policy.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);
      policy.CategoryRetention["billing"] = TimeSpan.FromDays(365);
      policy.PlaceLegalHold(new AuditScopeKey("guild", "g-held"));
      policy.PlaceLegalHold(new AuditScopeKey(null, "untyped-held"));
      policy.PlaceLegalHold(AuditScopeKey.Global);

      await new EfCoreFactoryAuditSink<TestAuditDbContext>(sqliteFactory).WriteBatchAsync(seedRecords);
      var sqliteReader = new EfCoreAuditReader<TestAuditDbContext>(sqliteFactory, timeProvider: clock);
      var sqlitePurged = await sqliteReader.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(10));

      await Assert.That(sqlitePurged).IsEqualTo(1);
      await Assert.That(await sqliteReader.CountAsync(new AuditQuery())).IsEqualTo(5);

      await new EfCoreFactoryAuditSink<TestAuditDbContext>(inMemFactory).WriteBatchAsync(seedRecords);
      var inMemReader = new EfCoreAuditReader<TestAuditDbContext>(inMemFactory, timeProvider: clock);
      var inMemPurged = await inMemReader.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(10));

      await Assert.That(inMemPurged).IsEqualTo(1);
      await Assert.That(await inMemReader.CountAsync(new AuditQuery())).IsEqualTo(5);
   }
}
