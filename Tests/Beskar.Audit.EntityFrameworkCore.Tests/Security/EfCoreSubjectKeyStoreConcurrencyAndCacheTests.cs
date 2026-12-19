using System.Security.Cryptography;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Security;

public sealed class EfCoreSubjectKeyStoreConcurrencyAndCacheTests
{
   [Test]
   public async Task ConcurrentGetOrCreateKeyDeterministicCollisionReturnsIdenticalKeyWithMasterKek()
   {
      var clock = new DeterministicTimeProvider();
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var setupOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      await using (var init = new TestAuditDbContext(setupOptions))
      {
         await init.Database.EnsureCreatedAsync();
      }

      var selectCount = 0;
      using var bothSelected = new CountdownEvent(2);

      var barrier = new CallbackDbCommandInterceptor
      {
         OnReaderExecuted = cmd =>
         {
            if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
               && cmd.CommandText.Contains("AuditSubjectKeyEntity", StringComparison.OrdinalIgnoreCase)
               && Interlocked.Increment(ref selectCount) <= 2)
            {
               bothSelected.Signal();
               bothSelected.Wait();
            }
         }
      };

      var racingOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(barrier)
         .Options;

      var racingFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(racingOptions));
      var masterKek = Enumerable.Range(10, 32).Select(static i => (byte)i).ToArray();

      using var podA = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(racingFactory, masterKek, clock);
      using var podB = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(racingFactory, masterKek, clock);

      var taskA = Task.Run(() => podA.GetOrCreateKey("sub-collision"));
      var taskB = Task.Run(() => podB.GetOrCreateKey("sub-collision"));

      var keys = await Task.WhenAll(taskA, taskB);

      await Assert.That(keys[0].Length).IsEqualTo(32);
      await Assert.That(keys[1].Length).IsEqualTo(32);
      await Assert.That(keys[0].SequenceEqual(keys[1])).IsTrue();
      await Assert.That(Volatile.Read(ref selectCount)).IsGreaterThanOrEqualTo(3);

      await using var verifyDb = new TestAuditDbContext(setupOptions);
      await Assert.That(await verifyDb.Set<AuditSubjectKeyEntity>().CountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task SixConcurrentPodsRacingOnBrandNewSubjectAllReceiveSameKey()
   {
      var clock = new DeterministicTimeProvider();
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      const int podCount = 6;
      using var ready = new CountdownEvent(podCount);
      using var go = new ManualResetEventSlim(false);

      var stores = Enumerable.Range(0, podCount)
         .Select(_ => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock))
         .ToArray();

      try
      {
         var tasks = stores.Select(store => Task.Run(() =>
         {
            ready.Signal();
            go.Wait();
            return store.GetOrCreateKey("sub-six-way-race");
         })).ToArray();

         ready.Wait();
         go.Set();

         var results = await Task.WhenAll(tasks);

         for (var i = 0; i < results.Length; i++)
         {
            await Assert.That(results[i].Length).IsEqualTo(32);
            await Assert.That(results[i].SequenceEqual(results[0])).IsTrue();
         }

         await using var verifyDb = factory.CreateDbContext();
         await Assert.That(await verifyDb.Set<AuditSubjectKeyEntity>().CountAsync()).IsEqualTo(1);
      }
      finally
      {
         for (var i = 0; i < stores.Length; i++)
         {
            stores[i].Dispose();
         }
      }
   }

   [Test]
   public async Task ConcurrentShredVsGetOrCreateRaceShredsWinnerKeyAndReturnsTrue()
   {
      var clock = new DeterministicTimeProvider();
      await using var tempDb = await TempFileSqliteDatabase.CreateAsync();

      var setupOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .Options;

      await using (var init = new TestAuditDbContext(setupOptions))
      {
         await init.Database.EnsureCreatedAsync();
      }

      var creatorSelected = new ManualResetEventSlim(false);
      var shredderSelected = new ManualResetEventSlim(false);
      var creatorInserted = new ManualResetEventSlim(false);

      var creatorSelects = 0;
      var creatorOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(new CallbackDbCommandInterceptor
         {
            OnReaderExecuted = cmd =>
            {
               if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
                  && Interlocked.Increment(ref creatorSelects) == 1)
               {
                  creatorSelected.Set();
                  shredderSelected.Wait();
               }
            }
         })
         .Options;

      var shredderSelects = 0;
      var shredderInserts = 0;
      var shredderOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(tempDb.ConnectionString)
         .AddInterceptors(new CallbackDbCommandInterceptor
         {
            OnReaderExecuting = cmd =>
            {
               if (cmd.CommandText.Contains("INSERT", StringComparison.OrdinalIgnoreCase)
                  && Interlocked.Increment(ref shredderInserts) == 1)
               {
                  creatorInserted.Wait();
               }
            },
            OnReaderExecuted = cmd =>
            {
               if (cmd.CommandText.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
                  && Interlocked.Increment(ref shredderSelects) == 1)
               {
                  shredderSelected.Set();
                  creatorSelected.Wait();
               }
            },
            OnNonQueryExecuting = cmd =>
            {
               if (cmd.CommandText.Contains("INSERT", StringComparison.OrdinalIgnoreCase)
                  && Interlocked.Increment(ref shredderInserts) == 1)
               {
                  creatorInserted.Wait();
               }
            }
         })
         .Options;

      var creatorFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(creatorOptions));
      var shredderFactory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(shredderOptions));

      using var creatorStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(creatorFactory, timeProvider: clock);
      using var shredderStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(shredderFactory, timeProvider: clock);

      var createTask = Task.Run(() =>
      {
         var created = creatorStore.GetOrCreateKey("sub-shred-race");
         creatorInserted.Set();
         return created;
      });

      var shredTask = Task.Run(() => shredderStore.ShredSubject("sub-shred-race"));

      await Task.WhenAll(createTask, shredTask);

      await Assert.That(createTask.Result.Length).IsEqualTo(32);
      await Assert.That(shredTask.Result).IsTrue();

      using var freshStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(
         new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(setupOptions)),
         timeProvider: clock);

      await Assert.That(freshStore.TryGetKey("sub-shred-race")).IsNull();
      await Assert.That(() => freshStore.GetOrCreateKey("sub-shred-race")).Throws<InvalidOperationException>();
   }

   [Test]
   public async Task PreShredTombstoneReturnsFalsePersistsRowAndBlocksFutureKeyCreationAcrossInstances()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      using (var storeA = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock))
      {
         var firstShred = storeA.ShredSubject("sub-never-existed");
         var secondShred = storeA.ShredSubject("sub-never-existed");

         await Assert.That(firstShred).IsFalse();
         await Assert.That(secondShred).IsFalse();
         await Assert.That(storeA.TryGetKey("sub-never-existed")).IsNull();
         await Assert.That(() => storeA.GetOrCreateKey("sub-never-existed")).Throws<InvalidOperationException>();
      }

      await using (var inspectDb = factory.CreateDbContext())
      {
         var tombstone = await inspectDb.Set<AuditSubjectKeyEntity>()
            .SingleAsync(k => k.SubjectId == "sub-never-existed");

         await Assert.That(tombstone.KeyBytes).IsNull();
         await Assert.That(tombstone.ShreddedAtUtcTicks).IsEqualTo(clock.GetUtcNow().UtcTicks);
      }

      using var storeB = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock);

      await Assert.That(storeB.TryGetKey("sub-never-existed")).IsNull();
      await Assert.That(() => storeB.GetOrCreateKey("sub-never-existed")).Throws<InvalidOperationException>();
   }

   [Test]
   public async Task NegativeCacheTtlThrowsArgumentOutOfRangeException()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await Assert.That(() => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(
         factory,
         cacheTtl: TimeSpan.FromMilliseconds(-1))).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task NullFactoryAndInvalidArgumentChecksThrowExpectedExceptions()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await Assert.That(() => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(null!))
         .Throws<ArgumentNullException>();
      await Assert.That(() => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, new byte[31]))
         .Throws<ArgumentException>();
      await Assert.That(() => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, new byte[33]))
         .Throws<ArgumentException>();

      using var store = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory);

      await Assert.That(() => store.GetOrCreateKey(null!)).Throws<ArgumentException>();
      await Assert.That(() => store.GetOrCreateKey("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task ZeroCacheTtlBypassesInMemoryCacheCompletely()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      using var podA = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(
         factory,
         timeProvider: clock,
         cacheTtl: TimeSpan.Zero);

      using var podB = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(
         factory,
         timeProvider: clock,
         cacheTtl: TimeSpan.Zero);

      var created = podA.GetOrCreateKey("sub-nocache");
      await Assert.That(podB.TryGetKey("sub-nocache")!.SequenceEqual(created)).IsTrue();

      await Assert.That(podA.ShredSubject("sub-nocache")).IsTrue();

      await Assert.That(podB.TryGetKey("sub-nocache")).IsNull();
      await Assert.That(() => podB.GetOrCreateKey("sub-nocache")).Throws<InvalidOperationException>();
   }

   [Test]
   public async Task CacheTtlExactExpirationBoundaryServesBeforeAndRevalidatesAtBoundary()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var ttl = TimeSpan.FromSeconds(60);

      using var podA = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock, cacheTtl: ttl);
      using var podB = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock, cacheTtl: ttl);

      var key = podA.GetOrCreateKey("sub-ttl-boundary");
      await Assert.That(podB.TryGetKey("sub-ttl-boundary")!.SequenceEqual(key)).IsTrue();

      await Assert.That(podA.ShredSubject("sub-ttl-boundary")).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(60) - TimeSpan.FromTicks(1));
      var stillCached = podB.TryGetKey("sub-ttl-boundary");
      await Assert.That(stillCached).IsNotNull();
      await Assert.That(stillCached!.SequenceEqual(key)).IsTrue();

      clock.Advance(TimeSpan.FromTicks(1));
      var afterExpiry = podB.TryGetKey("sub-ttl-boundary");
      await Assert.That(afterExpiry).IsNull();
   }

   [Test]
   public async Task ShredSubjectImmediatelyInvalidatesLocalCacheBeforeTtlExpires()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      using var store = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(
         factory,
         timeProvider: clock,
         cacheTtl: TimeSpan.FromHours(1));

      var key = store.GetOrCreateKey("sub-local-evict");
      await Assert.That(key.Length).IsEqualTo(32);

      await Assert.That(store.ShredSubject("sub-local-evict")).IsTrue();
      await Assert.That(store.TryGetKey("sub-local-evict")).IsNull();
      await Assert.That(() => store.GetOrCreateKey("sub-local-evict")).Throws<InvalidOperationException>();
   }

   [Test]
   public async Task SubjectIdExceedingStackAadThresholdUsesPooledAadBufferForWrapAndUnwrap()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var masterKek = Enumerable.Range(1, 32).Select(static i => (byte)(i * 3)).ToArray();
      var longSubjectId = "sub-" + new string('a', 320);

      byte[] originalKey;

      using (var writer = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, masterKek, clock))
      {
         originalKey = writer.GetOrCreateKey(longSubjectId);
      }

      using var reader = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, masterKek, clock);
      var reloaded = reader.TryGetKey(longSubjectId);

      await Assert.That(reloaded).IsNotNull();
      await Assert.That(reloaded!.Length).IsEqualTo(32);
      await Assert.That(reloaded.SequenceEqual(originalKey)).IsTrue();
   }

   [Test]
   [Arguments(16)]
   [Arguments(31)]
   [Arguments(33)]
   [Arguments(60)]
   public async Task RawModeInvalidStoredKeyLengthThrowsCryptographicException(int storedLength)
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();

         init.Set<AuditSubjectKeyEntity>().Add(new AuditSubjectKeyEntity
         {
            SubjectId = "sub-bad-raw",
            KeyBytes = new byte[storedLength],
            CreatedAtUtcTicks = clock.GetUtcNow().UtcTicks
         });

         await init.SaveChangesAsync();
      }

      using var rawStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock);

      await Assert.That(() => rawStore.TryGetKey("sub-bad-raw")).Throws<CryptographicException>();
      await Assert.That(() => rawStore.GetOrCreateKey("sub-bad-raw")).Throws<CryptographicException>();
   }

   [Test]
   public async Task MutatingCallerMasterKekBufferAfterConstructionDoesNotCorruptWrapping()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var kekOriginal = Enumerable.Range(20, 32).Select(static i => (byte)i).ToArray();
      byte[] kekMutable = [.. kekOriginal];

      using var store = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekMutable, clock);
      Array.Clear(kekMutable);

      var created = store.GetOrCreateKey("sub-defensive-copy");

      using var verifier = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekOriginal, clock);
      var unwrapped = verifier.TryGetKey("sub-defensive-copy");

      await Assert.That(unwrapped).IsNotNull();
      await Assert.That(unwrapped!.SequenceEqual(created)).IsTrue();
   }
}
