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

namespace Beskar.Audit.EntityFrameworkCore.Tests.Interceptors;

public sealed class SaveChangesInterceptorRollbackAndLifecycleTests
{
   [Test]
   public async Task FailedFirstSaveAsyncDetachesAddedScopeHeadAndRecoversAtSequenceOne()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var setupDb = new RichInterceptorDbContext(options))
      {
         await setupDb.Database.EnsureCreatedAsync();

         setupDb.Clients.Add(new ClientAssignedTrackedEntity
         {
            Id = "c-seed",
            ScopeName = "scope-seed",
            Slug = "taken-slug",
            Title = "Seed"
         });

         await setupDb.SaveChangesAsync();
      }

      await using (var db = new RichInterceptorDbContext(options))
      {
         var failing = new ClientAssignedTrackedEntity
         {
            Id = "c-first",
            ScopeName = "scope-fresh",
            Slug = "taken-slug",
            Title = "First Attempt"
         };

         db.Clients.Add(failing);

         await Assert.That(async () => await db.SaveChangesAsync()).Throws<DbUpdateException>();

         await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Any()).IsFalse();
         await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Any()).IsFalse();
         await Assert.That(db.ChangeTracker.Entries<AuditScopeHeadEntity>().Any()).IsFalse();

         clock.Advance(TimeSpan.FromSeconds(2));
         failing.Slug = "unique-fresh-slug";
         await db.SaveChangesAsync();
      }

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-fresh"));
      var entries = (await reader.QueryPageAsync(new AuditQuery
      {
         ScopeType = "client",
         ScopeId = "scope-fresh",
         SortDirection = AuditSortDirection.Ascending
      })).Items;

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
      await Assert.That(entries.Count).IsEqualTo(1);
      await Assert.That(entries[0].ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task FailedFirstSaveSyncDetachesAddedScopeHeadAndRecoversAtSequenceOne()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var setupDb = new RichInterceptorDbContext(options))
      {
         await setupDb.Database.EnsureCreatedAsync();

         setupDb.Clients.Add(new ClientAssignedTrackedEntity
         {
            Id = "c-seed-sync",
            ScopeName = "scope-seed-sync",
            Slug = "taken-sync-slug",
            Title = "Seed Sync"
         });

         setupDb.SaveChanges();
      }

      await using (var db = new RichInterceptorDbContext(options))
      {
         var failing = new ClientAssignedTrackedEntity
         {
            Id = "c-first-sync",
            ScopeName = "scope-fresh-sync",
            Slug = "taken-sync-slug",
            Title = "First Sync Attempt"
         };

         db.Clients.Add(failing);

         await Assert.That(() => db.SaveChanges()).Throws<DbUpdateException>();

         await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Any()).IsFalse();
         await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Any()).IsFalse();
         await Assert.That(db.ChangeTracker.Entries<AuditScopeHeadEntity>().Any()).IsFalse();

         clock.Advance(TimeSpan.FromSeconds(2));
         failing.Slug = "recovered-sync-slug";
         db.SaveChanges();
      }

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-fresh-sync"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
      await Assert.That(verification.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task FailedSecondSaveAsyncRestoresExistingScopeHeadAndProducesContiguousChain()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var first = new ClientAssignedTrackedEntity
      {
         Id = "c-1",
         ScopeName = "scope-rb",
         Slug = "dup-slug",
         Title = "First"
      };

      db.Clients.Add(first);
      await db.SaveChangesAsync();

      var head = await db.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:scope-rb");
      var originalHash = head.LastHash;
      var originalUpdatedTicks = head.UpdatedAtUtcTicks;

      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(head.Version).IsEqualTo(1L);

      clock.Advance(TimeSpan.FromSeconds(5));

      var second = new ClientAssignedTrackedEntity
      {
         Id = "c-2",
         ScopeName = "scope-rb",
         Slug = "dup-slug",
         Title = "Second"
      };

      db.Clients.Add(second);

      await Assert.That(async () => await db.SaveChangesAsync()).Throws<DbUpdateException>();

      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(head.LastHash).IsEqualTo(originalHash);
      await Assert.That(head.UpdatedAtUtcTicks).IsEqualTo(originalUpdatedTicks);
      await Assert.That(head.Version).IsEqualTo(1L);
      await Assert.That(db.Entry(head).State).IsEqualTo(EntityState.Unchanged);

      clock.Advance(TimeSpan.FromSeconds(5));
      second.Slug = "recovered-slug";
      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-rb"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(verification.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(2));
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task FailedSecondSaveSyncRestoresExistingScopeHeadAndProducesContiguousChain()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var first = new ClientAssignedTrackedEntity
      {
         Id = "cs-1",
         ScopeName = "scope-rbsync",
         Slug = "dup-sync",
         Title = "First Sync"
      };

      db.Clients.Add(first);
      db.SaveChanges();

      var head = await db.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:scope-rbsync");
      var originalHash = head.LastHash;
      var originalUpdatedTicks = head.UpdatedAtUtcTicks;

      clock.Advance(TimeSpan.FromSeconds(5));

      var second = new ClientAssignedTrackedEntity
      {
         Id = "cs-2",
         ScopeName = "scope-rbsync",
         Slug = "dup-sync",
         Title = "Second Sync"
      };

      db.Clients.Add(second);

      await Assert.That(() => db.SaveChanges()).Throws<DbUpdateException>();

      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(head.LastHash).IsEqualTo(originalHash);
      await Assert.That(head.UpdatedAtUtcTicks).IsEqualTo(originalUpdatedTicks);
      await Assert.That(head.Version).IsEqualTo(1L);
      await Assert.That(db.Entry(head).State).IsEqualTo(EntityState.Unchanged);

      clock.Advance(TimeSpan.FromSeconds(5));
      second.Slug = "recovered-sync";
      db.SaveChanges();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-rbsync"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(verification.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(2));
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task FailedMultiEntityBatchInSameScopeRestoresHeadToPreBatchSnapshot()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "m-1",
         ScopeName = "scope-multi",
         Slug = "existing-slug",
         Title = "Initial"
      });

      await db.SaveChangesAsync();

      var head = await db.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:scope-multi");
      var hashAfterFirst = head.LastHash;

      clock.Advance(TimeSpan.FromSeconds(3));

      var goodInBatch = new ClientAssignedTrackedEntity
      {
         Id = "m-2",
         ScopeName = "scope-multi",
         Slug = "new-slug-2",
         Title = "Batch Item 1"
      };

      var collidingInBatch = new ClientAssignedTrackedEntity
      {
         Id = "m-3",
         ScopeName = "scope-multi",
         Slug = "existing-slug",
         Title = "Batch Item 2"
      };

      db.Clients.AddRange(goodInBatch, collidingInBatch);

      await Assert.That(async () => await db.SaveChangesAsync()).Throws<DbUpdateException>();

      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(head.LastHash).IsEqualTo(hashAfterFirst);
      await Assert.That(head.Version).IsEqualTo(1L);
      await Assert.That(db.Entry(head).State).IsEqualTo(EntityState.Unchanged);
      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(3));
      collidingInBatch.Slug = "new-slug-3";
      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-multi"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(3);
   }

   [Test]
   public async Task SaveChangesCanceledAsyncMidCommandRollsBackPendingBatchCleanly()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);
      var cts = new CancellationTokenSource();
      var cancelOnce = 0;

      var commandInterceptor = new CallbackDbCommandInterceptor
      {
         OnReaderExecutingAsync = (cmd, _) =>
         {
            if (cmd.CommandText.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("Clients", StringComparison.OrdinalIgnoreCase)
               && Interlocked.Exchange(ref cancelOnce, 1) == 0)
            {
               cts.Cancel();
            }

            return ValueTask.CompletedTask;
         },
         OnNonQueryExecutingAsync = (cmd, _) =>
         {
            if (cmd.CommandText.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("Clients", StringComparison.OrdinalIgnoreCase)
               && Interlocked.Exchange(ref cancelOnce, 1) == 0)
            {
               cts.Cancel();
            }

            return ValueTask.CompletedTask;
         }
      };

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor, commandInterceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "c-seed",
         ScopeName = "scope-cancel",
         Slug = "cancel-seed",
         Title = "Seed"
      });

      await db.SaveChangesAsync();

      var head = await db.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:scope-cancel");
      var savedHash = head.LastHash;

      clock.Advance(TimeSpan.FromSeconds(4));

      db.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "c-cancel",
         ScopeName = "scope-cancel",
         Slug = "cancel-target",
         Title = "To Be Canceled"
      });

      await Assert.That(async () => await db.SaveChangesAsync(cts.Token)).Throws<OperationCanceledException>();

      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Count(e => e.State == EntityState.Added)).IsEqualTo(0);
      await Assert.That(head.LastSequence).IsEqualTo(1L);
      await Assert.That(head.LastHash).IsEqualTo(savedHash);
      await Assert.That(head.Version).IsEqualTo(1L);
      await Assert.That(db.Entry(head).State).IsEqualTo(EntityState.Unchanged);

      clock.Advance(TimeSpan.FromSeconds(4));
      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-cancel"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task SaveChangesCanceledAsyncWithPreCanceledTokenRollsBackWithoutOrphans()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "c-precancel",
         ScopeName = "scope-precancel",
         Slug = "precancel-slug",
         Title = "PreCanceled"
      });

      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await db.SaveChangesAsync(cts.Token)).Throws<OperationCanceledException>();

      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Any()).IsFalse();
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Any()).IsFalse();
      await Assert.That(db.ChangeTracker.Entries<AuditScopeHeadEntity>().Any()).IsFalse();

      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-precancel"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task SaveChangesCanceledSyncRollsBackPendingBatchCleanly()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);
      var shouldThrow = true;

      var commandInterceptor = new CallbackDbCommandInterceptor
      {
         OnReaderExecuting = cmd =>
         {
            if (shouldThrow && cmd.CommandText.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase))
            {
               shouldThrow = false;
               throw new OperationCanceledException("Sync command canceled.");
            }
         },
         OnNonQueryExecuting = cmd =>
         {
            if (shouldThrow && cmd.CommandText.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase))
            {
               shouldThrow = false;
               throw new OperationCanceledException("Sync command canceled.");
            }
         }
      };

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor, commandInterceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "c-sync-cancel",
         ScopeName = "scope-sync-cancel",
         Slug = "sync-cancel-slug",
         Title = "Sync Cancel"
      });

      await Assert.That(() => db.SaveChanges()).Throws<OperationCanceledException>();

      await Assert.That(db.ChangeTracker.Entries<AuditEntryEntity>().Any()).IsFalse();
      await Assert.That(db.ChangeTracker.Entries<AuditOutboxEntity>().Any()).IsFalse();
      await Assert.That(db.ChangeTracker.Entries<AuditScopeHeadEntity>().Any()).IsFalse();

      db.SaveChanges();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-sync-cancel"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task SyncSaveChangesWithDeferredDatabaseGeneratedKeyAuditsHashChainAndOutbox()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var entity = new EncapsulatedTrackedEntity
      {
         TenantId = "t-sync-def",
         Slug = "sync-deferred",
         OwnerEmail = "sync@example.com"
      };

      entity.SetSecrets("secret-1", "note-1");
      db.AutoItems.Add(entity);
      db.SaveChanges();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-sync-def"));
      var auditEntry = await verifyDb.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entity.Id).IsGreaterThan(0);
      await Assert.That(auditEntry.TargetId).IsEqualTo(entity.Id.ToString(CultureInfo.InvariantCulture));
      await Assert.That(auditEntry.EventCode).IsEqualTo("entity.encapsulatedtrackedentity.created");
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task SyncSaveChangesMixedDeferredAndNonDeferredEntitiesProducesValidChains()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var client = new ClientAssignedTrackedEntity
      {
         Id = "mix-c1",
         ScopeName = "mix-scope",
         Slug = "mix-client-1",
         Title = "Client"
      };

      var autoItem = new EncapsulatedTrackedEntity
      {
         TenantId = "mix-tenant",
         Slug = "mix-auto-1",
         OwnerEmail = "mix@example.com"
      };

      autoItem.SetSecrets("s", "n");

      db.Clients.Add(client);
      db.AutoItems.Add(autoItem);
      db.SaveChanges();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var clientChain = await reader.VerifyChainAsync(new AuditScopeKey("client", "mix-scope"));
      var tenantChain = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "mix-tenant"));

      await Assert.That(clientChain.IsValid).IsTrue();
      await Assert.That(clientChain.VerifiedCount).IsEqualTo(1);
      await Assert.That(tenantChain.IsValid).IsTrue();
      await Assert.That(tenantChain.VerifiedCount).IsEqualTo(1);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task AsyncSaveChangesMixedDeferredAndNonDeferredEntitiesProducesValidChains()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var client = new ClientAssignedTrackedEntity
      {
         Id = "amix-c1",
         ScopeName = "amix-scope",
         Slug = "amix-client-1",
         Title = "Async Client"
      };

      var autoItem = new EncapsulatedTrackedEntity
      {
         TenantId = "amix-tenant",
         Slug = "amix-auto-1",
         OwnerEmail = "amix@example.com"
      };

      autoItem.SetSecrets("s", "n");

      db.Clients.Add(client);
      db.AutoItems.Add(autoItem);
      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var clientChain = await reader.VerifyChainAsync(new AuditScopeKey("client", "amix-scope"));
      var tenantChain = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "amix-tenant"));

      await Assert.That(clientChain.IsValid).IsTrue();
      await Assert.That(clientChain.VerifiedCount).IsEqualTo(1);
      await Assert.That(tenantChain.IsValid).IsTrue();
      await Assert.That(tenantChain.VerifiedCount).IsEqualTo(1);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task SyncSaveChangesWithDeferredKeyRollsBackCleanlyInsideExplicitTransaction()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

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
         using var tx = db.Database.BeginTransaction();

         var entity = new EncapsulatedTrackedEntity
         {
            TenantId = "t-tx-rb",
            Slug = "tx-rolled-back",
            OwnerEmail = "rb@example.com"
         };

         entity.SetSecrets("s", "n");
         db.AutoItems.Add(entity);
         db.SaveChanges();

         tx.Rollback();
      }

      await using var verifyDb = new RichInterceptorDbContext(options);

      await Assert.That(await verifyDb.AutoItems.CountAsync()).IsEqualTo(0);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
      await Assert.That(await verifyDb.Set<AuditScopeHeadEntity>().CountAsync()).IsEqualTo(0);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(0);
   }

   [Test]
   public async Task ConcurrentScopeHeadRaceThrowsDbUpdateConcurrencyExceptionAndPreservesWinnerChain()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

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
            Id = "race-seed",
            ScopeName = "race-scope",
            Slug = "race-seed-slug",
            Title = "Seed"
         });

         await init.SaveChangesAsync();
      }

      await using var winnerDb = new RichInterceptorDbContext(options);
      await using var loserDb = new RichInterceptorDbContext(options);

      var loserHead = await loserDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:race-scope");
      var originalLoserHash = loserHead.LastHash;
      var originalLoserUpdatedTicks = loserHead.UpdatedAtUtcTicks;

      await Assert.That(loserHead.LastSequence).IsEqualTo(1L);
      await Assert.That(loserHead.Version).IsEqualTo(1L);

      clock.Advance(TimeSpan.FromSeconds(5));
      winnerDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "race-win",
         ScopeName = "race-scope",
         Slug = "race-win-slug",
         Title = "Winner"
      });
      await winnerDb.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(5));
      loserDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "race-lose",
         ScopeName = "race-scope",
         Slug = "race-lose-slug",
         Title = "Loser"
      });

      await Assert.That(async () => await loserDb.SaveChangesAsync()).Throws<DbUpdateConcurrencyException>();

      var trackedLoserHeads = loserDb.ChangeTracker.Entries<AuditScopeHeadEntity>().ToList();

      await Assert.That(loserDb.ChangeTracker.Entries<AuditEntryEntity>().Count()).IsEqualTo(0);
      await Assert.That(loserDb.ChangeTracker.Entries<AuditOutboxEntity>().Count()).IsEqualTo(0);
      await Assert.That(trackedLoserHeads.Count).IsEqualTo(1);
      await Assert.That(trackedLoserHeads[0].Entity.LastSequence).IsEqualTo(1L);
      await Assert.That(trackedLoserHeads[0].Entity.LastHash).IsEqualTo(originalLoserHash);
      await Assert.That(trackedLoserHeads[0].Entity.UpdatedAtUtcTicks).IsEqualTo(originalLoserUpdatedTicks);
      await Assert.That(trackedLoserHeads[0].Entity.Version).IsEqualTo(1L);
      await Assert.That(trackedLoserHeads[0].State).IsEqualTo(EntityState.Unchanged);

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "race-scope"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(await verifyDb.Clients.CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task ConcurrentScopeHeadRaceSyncThrowsDbUpdateConcurrencyExceptionAndPreservesWinnerChain()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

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
            Id = "race-sync-seed",
            ScopeName = "race-scope-sync",
            Slug = "race-sync-seed-slug",
            Title = "Seed Sync"
         });

         init.SaveChanges();
      }

      await using var winnerDb = new RichInterceptorDbContext(options);
      await using var loserDb = new RichInterceptorDbContext(options);

      var loserHead = await loserDb.Set<AuditScopeHeadEntity>().SingleAsync(h => h.ScopeKey == "client:race-scope-sync");
      var originalLoserHash = loserHead.LastHash;
      var originalLoserUpdatedTicks = loserHead.UpdatedAtUtcTicks;

      await Assert.That(loserHead.LastSequence).IsEqualTo(1L);
      await Assert.That(loserHead.Version).IsEqualTo(1L);

      clock.Advance(TimeSpan.FromSeconds(5));
      winnerDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "race-sync-win",
         ScopeName = "race-scope-sync",
         Slug = "race-sync-win-slug",
         Title = "Winner Sync"
      });
      winnerDb.SaveChanges();

      clock.Advance(TimeSpan.FromSeconds(5));
      loserDb.Clients.Add(new ClientAssignedTrackedEntity
      {
         Id = "race-sync-lose",
         ScopeName = "race-scope-sync",
         Slug = "race-sync-lose-slug",
         Title = "Loser Sync"
      });

      await Assert.That(() => loserDb.SaveChanges()).Throws<DbUpdateConcurrencyException>();

      var trackedLoserHeads = loserDb.ChangeTracker.Entries<AuditScopeHeadEntity>().ToList();

      await Assert.That(loserDb.ChangeTracker.Entries<AuditEntryEntity>().Count()).IsEqualTo(0);
      await Assert.That(loserDb.ChangeTracker.Entries<AuditOutboxEntity>().Count()).IsEqualTo(0);
      await Assert.That(trackedLoserHeads.Count).IsEqualTo(1);
      await Assert.That(trackedLoserHeads[0].Entity.LastSequence).IsEqualTo(1L);
      await Assert.That(trackedLoserHeads[0].Entity.LastHash).IsEqualTo(originalLoserHash);
      await Assert.That(trackedLoserHeads[0].Entity.UpdatedAtUtcTicks).IsEqualTo(originalLoserUpdatedTicks);
      await Assert.That(trackedLoserHeads[0].Entity.Version).IsEqualTo(1L);
      await Assert.That(trackedLoserHeads[0].State).IsEqualTo(EntityState.Unchanged);

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);
      var verification = await reader.VerifyChainAsync(new AuditScopeKey("client", "race-scope-sync"));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
      await Assert.That(await verifyDb.Clients.CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(2);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(2);
   }

   [Test]
   public async Task MultipleScopesInSingleSaveChangesCreateIndependentValidHashChainsAndOutboxRows()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var interceptor = CreateChainedOutboxInterceptor(clock, hasher);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Clients.AddRange(
         new ClientAssignedTrackedEntity { Id = "s-a1", ScopeName = "scope-a", Slug = "a1", Title = "A1" },
         new ClientAssignedTrackedEntity { Id = "s-b1", ScopeName = "scope-b", Slug = "b1", Title = "B1" },
         new ClientAssignedTrackedEntity { Id = "s-a2", ScopeName = "scope-a", Slug = "a2", Title = "A2" },
         new ClientAssignedTrackedEntity { Id = "s-c1", ScopeName = "scope-c", Slug = "c1", Title = "C1" });

      await db.SaveChangesAsync();

      await using var verifyDb = new RichInterceptorDbContext(options);
      var reader = new EfCoreAuditReader<RichInterceptorDbContext>(verifyDb, hasher, clock);

      var verifyA = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-a"));
      var verifyB = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-b"));
      var verifyC = await reader.VerifyChainAsync(new AuditScopeKey("client", "scope-c"));

      await Assert.That(verifyA.IsValid).IsTrue();
      await Assert.That(verifyA.VerifiedCount).IsEqualTo(2);
      await Assert.That(verifyB.IsValid).IsTrue();
      await Assert.That(verifyB.VerifiedCount).IsEqualTo(1);
      await Assert.That(verifyC.IsValid).IsTrue();
      await Assert.That(verifyC.VerifiedCount).IsEqualTo(1);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(4);
      await Assert.That(await verifyDb.Set<AuditScopeHeadEntity>().CountAsync()).IsEqualTo(3);
   }

   [Test]
   public async Task SavingOnlyUnchangedOrUntrackedEntitiesCreatesZeroAuditEntries()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.Notes.Add(new UntrackedNoteEntity { Body = "Plain note" });
      await db.SaveChangesAsync();

      db.Notes.Add(new UntrackedNoteEntity { Body = "Second sync note" });
      db.SaveChanges();

      await Assert.That(await db.Notes.CountAsync()).IsEqualTo(2);
      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(0);
   }

   private static BeskarAuditSaveChangesInterceptor CreateChainedOutboxInterceptor(
      TimeProvider clock,
      Sha256AuditHasher hasher)
      => new(
         redactor: DefaultAuditRedactor.Instance,
         hasher: hasher,
         options: new EfCoreAuditInterceptorOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            TimeProvider = clock
         });
}
