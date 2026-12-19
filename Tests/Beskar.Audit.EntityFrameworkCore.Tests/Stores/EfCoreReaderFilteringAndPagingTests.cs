using System.Globalization;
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

public sealed class EfCoreReaderFilteringAndPagingTests
{
   [Test]
   public async Task DescendingCursorPaginationHandlesIdenticalTickTieBreakingAndCrossesTickBoundaries()
   {
      var clock = new DeterministicTimeProvider();
      var t1 = clock.GetUtcNow();
      var t2 = t1.AddSeconds(10);
      var t3 = t1.AddSeconds(20);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      AuditRecord[] seeded =
      [
         CreateWithFixedId(t1, "00000000-0000-7000-8000-000000000001", "t1.a"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000002", "t2.a"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000003", "t2.b"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000004", "t2.c"),
         CreateWithFixedId(t3, "00000000-0000-7000-8000-000000000005", "t3.a")
      ];

      await sink.WriteBatchAsync(seeded);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var collectedCodes = new List<string>();
      AuditCursor? cursor = null;

      while (true)
      {
         var page = await reader.QueryPageAsync(new AuditQuery
         {
            SortDirection = AuditSortDirection.Descending,
            Cursor = cursor,
            Limit = 1
         });

         await Assert.That(page.Items.Count).IsEqualTo(1);
         collectedCodes.Add(page.Items[0].EventCode);

         if (!page.HasMore)
         {
            await Assert.That(page.NextCursor).IsNull();
            break;
         }

         await Assert.That(page.NextCursor).IsNotNull();
         cursor = page.NextCursor;
      }

      string[] expected = ["t3.a", "t2.c", "t2.b", "t2.a", "t1.a"];

      await Assert.That(collectedCodes.SequenceEqual(expected)).IsTrue();
   }

   [Test]
   public async Task AscendingCursorPaginationHandlesIdenticalTickTieBreakingAndCrossesTickBoundaries()
   {
      var clock = new DeterministicTimeProvider();
      var t1 = clock.GetUtcNow();
      var t2 = t1.AddSeconds(10);
      var t3 = t1.AddSeconds(20);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      AuditRecord[] seeded =
      [
         CreateWithFixedId(t3, "00000000-0000-7000-8000-000000000005", "t3.a"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000004", "t2.c"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000002", "t2.a"),
         CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000003", "t2.b"),
         CreateWithFixedId(t1, "00000000-0000-7000-8000-000000000001", "t1.a")
      ];

      await sink.WriteBatchAsync(seeded);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var collectedCodes = new List<string>();
      AuditCursor? cursor = null;

      while (true)
      {
         var page = await reader.QueryPageAsync(new AuditQuery
         {
            SortDirection = AuditSortDirection.Ascending,
            Cursor = cursor,
            Limit = 1
         });

         await Assert.That(page.Items.Count).IsEqualTo(1);
         collectedCodes.Add(page.Items[0].EventCode);

         if (!page.HasMore)
         {
            break;
         }

         cursor = page.NextCursor;
      }

      string[] expected = ["t1.a", "t2.a", "t2.b", "t2.c", "t3.a"];

      await Assert.That(collectedCodes.SequenceEqual(expected)).IsTrue();
   }

   [Test]
   public async Task DescendingCursorWithMultiItemPageSpansSameTickAndEarlierTicks()
   {
      var clock = new DeterministicTimeProvider();
      var t1 = clock.GetUtcNow();
      var t2 = t1.AddSeconds(5);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      var r1 = CreateWithFixedId(t1, "00000000-0000-7000-8000-000000000001", "e1");
      var r2 = CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000002", "e2");
      var r3 = CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000003", "e3");
      var r4 = CreateWithFixedId(t2, "00000000-0000-7000-8000-000000000004", "e4");

      await sink.WriteBatchAsync([r1, r2, r3, r4]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var cursorAtE3 = AuditCursor.From(r3.OccurredAtUtc, r3.Id);

      var page = await reader.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Descending,
         Cursor = cursorAtE3,
         Limit = 3
      });

      await Assert.That(page.HasMore).IsFalse();
      await Assert.That(page.Items.Select(static r => r.EventCode).SequenceEqual(["e2", "e1"])).IsTrue();
   }

   [Test]
   public async Task UnboundedStreamingWithLimitZeroStreamsAllRecordsWithAndWithoutCursor()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      var r1 = CreateWithFixedId(t0, "00000000-0000-7000-8000-000000000001", "s1");
      var r2 = CreateWithFixedId(t0, "00000000-0000-7000-8000-000000000002", "s2");
      var r3 = CreateWithFixedId(t0.AddSeconds(5), "00000000-0000-7000-8000-000000000003", "s3");
      var r4 = CreateWithFixedId(t0.AddSeconds(10), "00000000-0000-7000-8000-000000000004", "s4");

      await sink.WriteBatchAsync([r1, r2, r3, r4]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var allAsc = new List<string>();
      await foreach (var item in reader.QueryAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      }))
      {
         allAsc.Add(item.EventCode);
      }

      var afterCursorAsc = new List<string>();
      await foreach (var item in reader.QueryAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Cursor = AuditCursor.From(r1.OccurredAtUtc, r1.Id),
         Limit = 0
      }))
      {
         afterCursorAsc.Add(item.EventCode);
      }

      var afterCursorDesc = new List<string>();
      await foreach (var item in reader.QueryAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Descending,
         Cursor = AuditCursor.From(r3.OccurredAtUtc, r3.Id),
         Limit = 0
      }))
      {
         afterCursorDesc.Add(item.EventCode);
      }

      await Assert.That(allAsc.SequenceEqual(["s1", "s2", "s3", "s4"])).IsTrue();
      await Assert.That(afterCursorAsc.SequenceEqual(["s2", "s3", "s4"])).IsTrue();
      await Assert.That(afterCursorDesc.SequenceEqual(["s2", "s1"])).IsTrue();
   }

   [Test]
   public async Task QueryPageDefaultsToFiftyWhenLimitIsZeroOrNegativeAndIgnoresOffsetWhenCursorProvided()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      var records = Enumerable.Range(1, 3)
         .Select(i => TestRecordFactory.Create(
            t0.AddSeconds(i),
            eventCode: "p." + i.ToString(CultureInfo.InvariantCulture)))
         .ToArray();

      await sink.WriteBatchAsync(records);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var zeroLimitPage = await reader.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      });

      var cursorWithOffset = await reader.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Cursor = AuditCursor.From(records[0].OccurredAtUtc, records[0].Id),
         Offset = 2,
         Limit = 10
      });

      await Assert.That(zeroLimitPage.Items.Count).IsEqualTo(3);
      await Assert.That(zeroLimitPage.HasMore).IsFalse();
      await Assert.That(cursorWithOffset.Items.Select(static r => r.EventCode).SequenceEqual(["p.2", "p.3"])).IsTrue();
   }

   [Test]
   public async Task FromUtcAndToUtcFiltersEnforceInclusiveBoundariesAndInvertedRangeReturnsEmpty()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();
      var t1 = t0.AddTicks(100);
      var t2 = t0.AddTicks(200);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "at.t0"),
         TestRecordFactory.Create(t1, eventCode: "at.t1"),
         TestRecordFactory.Create(t2, eventCode: "at.t2")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var exactInclusive = await reader.QueryPageAsync(new AuditQuery
      {
         FromUtc = t1,
         ToUtc = t1
      });

      var excludedByOneTick = await reader.QueryPageAsync(new AuditQuery
      {
         FromUtc = t0.AddTicks(1),
         ToUtc = t2.AddTicks(-1)
      });

      var inverted = await reader.QueryPageAsync(new AuditQuery
      {
         FromUtc = t2,
         ToUtc = t0
      });

      await Assert.That(exactInclusive.Items.Select(static r => r.EventCode).SequenceEqual(["at.t1"])).IsTrue();
      await Assert.That(excludedByOneTick.Items.Select(static r => r.EventCode).SequenceEqual(["at.t1"])).IsTrue();
      await Assert.That(inverted.Items.Count).IsEqualTo(0);
      await Assert.That(await reader.CountAsync(new AuditQuery { FromUtc = t2, ToUtc = t0 })).IsEqualTo(0);
   }

   [Test]
   public async Task EventCodesFilterSupportsMultipleCodesAndEmptyListMatchesAll()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "auth.login"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "auth.logout"),
         TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "billing.charge")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var multi = await reader.QueryPageAsync(new AuditQuery
      {
         EventCodes = ["auth.login", "billing.charge"],
         SortDirection = AuditSortDirection.Ascending
      });

      var emptyList = await reader.QueryPageAsync(new AuditQuery
      {
         EventCodes = [],
         SortDirection = AuditSortDirection.Ascending
      });

      await Assert.That(multi.Items.Select(static r => r.EventCode).SequenceEqual(["auth.login", "billing.charge"])).IsTrue();
      await Assert.That(emptyList.Items.Count).IsEqualTo(3);
   }

   [Test]
   public async Task SearchTextMatchesEachOfMessageEventCodePayloadJsonExtraJsonAndIgnoresWhitespace()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "ev.alpha", message: "MsgNeedleOnly", payloadJson: """{"a":1}""", extraJson: null),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "ev.CodeNeedleOnly", message: "plain", payloadJson: """{"a":2}""", extraJson: null),
         TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "ev.gamma", message: "plain", payloadJson: """{"k":"PayloadNeedleOnly"}""", extraJson: null),
         TestRecordFactory.Create(t0.AddSeconds(3), eventCode: "ev.delta", message: "plain", payloadJson: """{"a":4}""", extraJson: """{"x":"ExtraNeedleOnly"}""")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var byMessage = await reader.QueryPageAsync(new AuditQuery { SearchText = "MsgNeedleOnly" });
      var byCode = await reader.QueryPageAsync(new AuditQuery { SearchText = "CodeNeedleOnly" });
      var byPayload = await reader.QueryPageAsync(new AuditQuery { SearchText = "PayloadNeedleOnly" });
      var byExtra = await reader.QueryPageAsync(new AuditQuery { SearchText = "ExtraNeedleOnly" });
      var byWhitespace = await reader.QueryPageAsync(new AuditQuery { SearchText = "   " });

      await Assert.That(byMessage.Items.Select(static r => r.EventCode).SequenceEqual(["ev.alpha"])).IsTrue();
      await Assert.That(byCode.Items.Select(static r => r.EventCode).SequenceEqual(["ev.CodeNeedleOnly"])).IsTrue();
      await Assert.That(byPayload.Items.Select(static r => r.EventCode).SequenceEqual(["ev.gamma"])).IsTrue();
      await Assert.That(byExtra.Items.Select(static r => r.EventCode).SequenceEqual(["ev.delta"])).IsTrue();
      await Assert.That(byWhitespace.Items.Count).IsEqualTo(4);
   }

   [Test]
   public async Task MinSeverityFilterIncludesEqualAndHigherAndExcludesLower()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "sev.trace", severity: AuditSeverity.Trace),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "sev.info", severity: AuditSeverity.Info),
         TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "sev.warn", severity: AuditSeverity.Warning),
         TestRecordFactory.Create(t0.AddSeconds(3), eventCode: "sev.crit", severity: AuditSeverity.Critical)
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      var result = await reader.QueryPageAsync(new AuditQuery
      {
         MinSeverity = AuditSeverity.Warning,
         SortDirection = AuditSortDirection.Ascending
      });

      await Assert.That(result.Items.Select(static r => r.EventCode).SequenceEqual(["sev.warn", "sev.crit"])).IsTrue();
   }

   [Test]
   public async Task IndividualIdentityScopeCategoryAndOperationIdFiltersIsolateMatchingRecords()
   {
      var clock = new DeterministicTimeProvider();
      var t0 = clock.GetUtcNow();
      var opTarget = AuditOperationId.NewId(t0);
      var opOther = AuditOperationId.NewId(t0.AddSeconds(1));

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(
            t0,
            eventCode: "match.row",
            category: "cat-match",
            scopeType: "st-match",
            scopeId: "si-match",
            actorId: "actor-match",
            targetId: "target-match",
            subjectId: "sub-match",
            operationId: opTarget),
         TestRecordFactory.Create(
            t0.AddSeconds(1),
            eventCode: "other.row",
            category: "cat-other",
            scopeType: "st-other",
            scopeId: "si-other",
            actorId: "actor-other",
            targetId: "target-other",
            subjectId: "sub-other",
            operationId: opOther)
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);

      await Assert.That((await reader.QueryPageAsync(new AuditQuery { ScopeType = "st-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { ScopeId = "si-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { ActorId = "actor-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { TargetId = "target-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { SubjectId = "sub-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { Category = "cat-match" })).Items.Single().EventCode).IsEqualTo("match.row");
      await Assert.That((await reader.QueryPageAsync(new AuditQuery { OperationId = opTarget })).Items.Single().EventCode).IsEqualTo("match.row");
   }

   [Test]
   public async Task ScopedDbContextConstructorSupportsAllOperationsWithoutDisposingCallerContext()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("scoped-reader-secret-key-32bytes", "k-scoped");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TrackedDisposeAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TrackedDisposeAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var t0 = clock.GetUtcNow();
      var sink = new EfCoreAuditSink<TrackedDisposeAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, EnableTransactionalHashChain = true },
         hasher);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(t0, eventCode: "scoped.1", scopeType: "guild", scopeId: "g-scoped"),
         TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "scoped.2", scopeType: "guild", scopeId: "g-scoped")
      ]);

      var reader = new EfCoreAuditReader<TrackedDisposeAuditDbContext>(db, hasher, clock);
      var scope = new AuditScopeKey("guild", "g-scoped");

      var page = await reader.QueryPageAsync(new AuditQuery { ScopeId = "g-scoped" });
      await Assert.That(page.Items.Count).IsEqualTo(2);
      await Assert.That(db.IsDisposed).IsFalse();

      var count = await reader.CountAsync(new AuditQuery { ScopeId = "g-scoped" });
      await Assert.That(count).IsEqualTo(2);
      await Assert.That(db.IsDisposed).IsFalse();

      var checkpoint = await reader.CreateAndStoreCheckpointAsync(scope, signer);
      await Assert.That(checkpoint).IsNotNull();
      await Assert.That(db.IsDisposed).IsFalse();

      var manualCp = AuditChainVerifier.CreateCheckpoint(
         new AuditScopeKey("guild", "g-manual"),
         AuditSequenceNumber.First,
         checkpoint!.HeadHash,
         signer,
         hasher,
         t0);

      await reader.SaveCheckpointAsync(manualCp);
      await Assert.That(db.IsDisposed).IsFalse();

      var latest = await reader.GetLatestCheckpointAsync(scope);
      await Assert.That(latest!.Id).IsEqualTo(checkpoint.Id);
      await Assert.That(db.IsDisposed).IsFalse();

      var checkpoints = new List<AuditCheckpoint>();
      await foreach (var cp in reader.GetCheckpointsAsync(scope))
      {
         checkpoints.Add(cp);
      }

      await Assert.That(checkpoints.Count).IsEqualTo(1);
      await Assert.That(db.IsDisposed).IsFalse();

      var verification = await reader.VerifyChainAsync(scope);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(db.IsDisposed).IsFalse();

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(1) };
      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
      var purged = await reader.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(5));

      await Assert.That(purged).IsEqualTo(2);
      await Assert.That(db.IsDisposed).IsFalse();
      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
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

   private static AuditRecord CreateWithFixedId(DateTimeOffset occurredAtUtc, string guidText, string eventCode)
      => new()
      {
         Id = new AuditRecordId(Guid.Parse(guidText, CultureInfo.InvariantCulture)),
         OccurredAtUtc = occurredAtUtc,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "g-1",
         PayloadJson = "{}"
      };
}
