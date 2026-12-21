using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests;

public sealed class EfCoreAuditRegressionTests
{
   [Test]
   public async Task DeferredIdentitySaveWithAcceptAllChangesFalseDoesNotReinsertDomainEntity()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         hasher: hasher,
         options: new EfCoreAuditInterceptorOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            TimeProvider = clock
         });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var init = new RichInterceptorDbContext(options))
      {
         await init.Database.EnsureCreatedAsync();
      }

      await using (var db = new RichInterceptorDbContext(options))
      {
         await using var tx = await db.Database.BeginTransactionAsync();

         var asyncItem = new EncapsulatedTrackedEntity
         {
            TenantId = "t-accept-false",
            Slug = "accept-false-async",
            OwnerEmail = "async@example.com"
         };

         asyncItem.SetSecrets("s1", "n1");
         db.AutoItems.Add(asyncItem);

         await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);

         await Assert.That(db.Entry(asyncItem).State).IsEqualTo(EntityState.Added);
         await tx.CommitAsync();
         db.ChangeTracker.AcceptAllChanges();

         await Assert.That(db.Entry(asyncItem).State).IsEqualTo(EntityState.Unchanged);
      }

      await using (var db = new RichInterceptorDbContext(options))
      {
         using var tx = db.Database.BeginTransaction();

         var syncItem = new EncapsulatedTrackedEntity
         {
            TenantId = "t-accept-false",
            Slug = "accept-false-sync",
            OwnerEmail = "sync@example.com"
         };

         syncItem.SetSecrets("s2", "n2");
         db.AutoItems.Add(syncItem);

         clock.Advance(TimeSpan.FromSeconds(1));
         db.SaveChanges(acceptAllChangesOnSuccess: false);

         await Assert.That(db.Entry(syncItem).State).IsEqualTo(EntityState.Added);
         tx.Commit();
         db.ChangeTracker.AcceptAllChanges();
      }

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-accept-false"));

      await Assert.That(await verifyDb.AutoItems.CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task AutoDetectChangesDisabledStillUpdatesScopeHeadWithoutChainFork()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.ChangeTracker.AutoDetectChangesEnabled = false;

      var sink = new EfCoreAuditSink<TestAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions
         {
            AutoSaveChanges = true,
            EnableTransactionalHashChain = true
         },
         hasher);

      for (var i = 0; i < 3; i++)
      {
         clock.Advance(TimeSpan.FromSeconds(1));
         await sink.WriteAsync(TestRecordFactory.Create(
            clock.GetUtcNow(),
            eventCode: $"auto.detect.{i}",
            scopeType: "tenant",
            scopeId: "t-nodetect"));
      }

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-nodetect"));
      var head = await verifyDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "tenant:t-nodetect");

      await Assert.That(head.LastSequence).IsEqualTo(3L);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
   }

   [Test]
   public async Task ConcurrencyFailureOnInterceptorReloadsStaleHeadAndSucceedsOnRetry()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         hasher: hasher,
         options: new EfCoreAuditInterceptorOptions
         {
            EnableTransactionalHashChain = true,
            TimeProvider = clock
         });

      await using var sharedDb = await SharedSqliteDatabase.CreateAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(sharedDb.ConnectionString)
         .AddInterceptors(interceptor)
         .Options;

      await using (var init = new RichInterceptorDbContext(options))
      {
         await init.Database.EnsureCreatedAsync();
         init.Clients.Add(new ClientAssignedTrackedEntity
         {
            Id = "retry-seed",
            ScopeName = "retry-scope",
            Slug = "retry-seed-slug",
            Title = "Seed"
         });
         await init.SaveChangesAsync();
      }

      await using var winnerDb = new RichInterceptorDbContext(options);
      await using var loserDb = new RichInterceptorDbContext(options);

      _ = await loserDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:retry-scope");

      clock.Advance(TimeSpan.FromSeconds(2));
      winnerDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "retry-win",
         ScopeName = "retry-scope",
         Slug = "retry-win-slug",
         Title = "Winner"
      });
      await winnerDb.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      loserDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "retry-lose",
         ScopeName = "retry-scope",
         Slug = "retry-lose-slug",
         Title = "Loser"
      });

      await Assert.That(async () => await loserDb.SaveChangesAsync()).Throws<DbUpdateConcurrencyException>();

      clock.Advance(TimeSpan.FromSeconds(2));
      await loserDb.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "retry-scope"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
   }

   [Test]
   public async Task EfCoreAuditSinkRollsBackStagedEntitiesOnAutoSaveFailure()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var sink = new EfCoreAuditSink<TestAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions
         {
            AutoSaveChanges = true,
            EnableTransactionalHashChain = true
         },
         hasher);

      var first = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sink.first", scopeType: "tenant", scopeId: "t-rb");
      await sink.WriteAsync(first);

      db.ChangeTracker.Clear();

      clock.Advance(TimeSpan.FromSeconds(1));
      var duplicateIdRecord = new AuditRecord
      {
         Id = first.Id,
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "sink.dup",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-rb",
         PayloadJson = "{}"
      };

      await Assert.That(async () => await sink.WriteAsync(duplicateIdRecord)).Throws<DbUpdateException>();
      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sink.second", scopeType: "tenant", scopeId: "t-rb"));

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-rb"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task DetachedConcurrencyUpdateCapturesBusinessFieldsAndIgnoredOnlyUpdateSkipsFabrication()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<ConcurrencyTrackedDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var init = new ConcurrencyTrackedDbContext(options))
      {
         await init.Database.EnsureCreatedAsync();
         init.Items.Add(new ConcurrencyTrackedEntity
         {
            Id = "item-1",
            TenantId = "t-diff",
            Title = "Original",
            Amount = 10m,
            LastTouchedTick = 1,
            RowVersion = 1
         });
         await init.SaveChangesAsync();
      }

      await using (var detachedDb = new ConcurrencyTrackedDbContext(options))
      {
         var detached = new ConcurrencyTrackedEntity
         {
            Id = "item-1",
            TenantId = "t-diff",
            Title = "Updated Title",
            Amount = 99m,
            LastTouchedTick = 2,
            RowVersion = 2
         };

         detachedDb.Attach(detached);
         detachedDb.Entry(detached).Property(static e => e.RowVersion).OriginalValue = 1;
         detachedDb.Entry(detached).State = EntityState.Modified;

         clock.Advance(TimeSpan.FromSeconds(1));
         await detachedDb.SaveChangesAsync();
      }

      await using (var ignoredDb = new ConcurrencyTrackedDbContext(options))
      {
         var loaded = await ignoredDb.Items.SingleAsync(e => e.Id == "item-1");
         loaded.LastTouchedTick = 500;
         ignoredDb.Entry(loaded).State = EntityState.Modified;

         clock.Advance(TimeSpan.FromSeconds(1));
         await ignoredDb.SaveChangesAsync();
      }

      await using var verifyDb = new ConcurrencyTrackedDbContext(options);
      var updates = await verifyDb.Set<AuditEntryEntity>()
         .Where(e => e.EventCode == "entity.concurrencytrackedentity.updated")
         .ToListAsync();

      await Assert.That(updates.Count).IsEqualTo(1);
      await Assert.That(updates[0].PayloadJson).Contains("Updated Title");
      await Assert.That(updates[0].PayloadJson).Contains("99");
   }

   [Test]
   public async Task VerifyChainDetectsUndefinedSeverityTamperingAndPurgeDeletesUndefinedSeverityRows()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var sink = new EfCoreAuditSink<TestAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions
         {
            AutoSaveChanges = true,
            EnableTransactionalHashChain = true
         },
         hasher);

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sec.tamper", scopeType: "tenant", scopeId: "t-sev");
      await sink.WriteAsync(record);

      await db.Set<AuditEntryEntity>().ExecuteUpdateAsync(static s => s.SetProperty(static e => e.Severity, (byte)99));

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-sev"));

      await Assert.That(verification.IsValid).IsFalse();
      await Assert.That(verification.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(7) };
      var deleted = await reader.PurgeExpiredAsync(policy, clock.GetUtcNow().AddDays(30));

      await Assert.That(deleted).IsEqualTo(1L);
   }

   [Test]
   public async Task UntrimmedAndWhitespaceScopesMatchVerifyChainAndLegalHolds()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      await using var db = new TestAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var sink = new EfCoreAuditSink<TestAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions
         {
            AutoSaveChanges = true,
            EnableTransactionalHashChain = true
         },
         hasher);

      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "scope.trimmed",
         scopeType: " tenant ",
         scopeId: " t-trim "));

      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "scope.whitespace",
         scopeType: "billing",
         scopeId: "   "));

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);

      var typedVerify = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-trim"));
      var globalVerify = await reader.VerifyChainAsync(AuditScopeKey.Global);

      await Assert.That(typedVerify.IsValid).IsTrue();
      await Assert.That(typedVerify.VerifiedCount).IsEqualTo(1);
      await Assert.That(globalVerify.IsValid).IsTrue();
      await Assert.That(globalVerify.VerifiedCount).IsEqualTo(1);

      var policy = new AuditRetentionPolicy
      {
         DefaultRetention = TimeSpan.FromDays(1)
      };

      policy.LegalHoldScopes.Add(new AuditScopeKey("tenant", "t-trim"));
      policy.LegalHoldScopes.Add(AuditScopeKey.Global);

      var deleted = await reader.PurgeExpiredAsync(policy, clock.GetUtcNow().AddDays(10));

      await Assert.That(deleted).IsEqualTo(0L);
   }
}
