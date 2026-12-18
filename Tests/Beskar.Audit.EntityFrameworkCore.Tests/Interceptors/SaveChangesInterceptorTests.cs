using Beskar.Audit.Context;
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

public sealed class SaveChangesInterceptorTests
{
   [Test]
   public async Task SaveChangesInterceptorAuditsCreateUpdateDeleteWithPrivacyAttributesHashChainAndOutbox()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      await Assert.That(() => new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { EnableTransactionalHashChain = true },
         hasher: null)).Throws<InvalidOperationException>();

      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         protector: protector,
         hasher: hasher,
         enrichers: [AuditAmbientContextEnricher.Instance],
         options: new EfCoreAuditInterceptorOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            DefaultSeverity = AuditSeverity.Notice,
            TimeProvider = clock
         });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var init = new TestAuditDbContext(options))
      {
         await init.Database.EnsureCreatedAsync();
      }

      var entityId = Guid.CreateVersion7(clock.GetUtcNow());

      using (AuditAmbientContext.Push(actorId: "u-admin", traceId: "tr-ef", clientIp: "198.51.100.4"))
      {
         await using var db = new TestAuditDbContext(options);

         var guild = new TrackedGuildEntity
         {
            Id = entityId,
            GuildId = "g-42",
            Title = "Knights",
            InternalScratch = "secret-scratch",
            ContactEmail = "lead@knights.test",
            ApiSecret = "raw-api-secret",
            OwnerFullName = "Arthur Pendragon",
            IsVerified = true,
            MemberCount = 12,
            StorageBytes = 1024L,
            Tier = 2,
            Flags = 3,
            Score = 9.5d,
            Weight = 1.5f,
            Balance = 42.75m,
            CreatedUtc = clock.GetUtcNow().UtcDateTime,
            UpdatedUtc = clock.GetUtcNow()
         };

         db.Guilds.Add(guild);
         await db.SaveChangesAsync();

         clock.Advance(TimeSpan.FromSeconds(5));
         guild.Title = "Royal Knights";
         guild.InternalScratch = "changed-but-ignored";
         db.SaveChanges();

         clock.Advance(TimeSpan.FromSeconds(5));
         guild.InternalScratch = "only-ignored-changed";
         await db.SaveChangesAsync();

         clock.Advance(TimeSpan.FromSeconds(5));
         db.Guilds.Remove(guild);
         await db.SaveChangesAsync();
      }

      await using var verifyDb = new TestAuditDbContext(options);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(verifyDb, hasher, clock);
      var entries = (await reader.QueryPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending
      })).Items;

      await Assert.That(entries.Count).IsEqualTo(3);
      await Assert.That(entries[0].EventCode).IsEqualTo("entity.trackedguildentity.created");
      await Assert.That(entries[1].EventCode).IsEqualTo("entity.trackedguildentity.updated");
      await Assert.That(entries[2].EventCode).IsEqualTo("entity.trackedguildentity.deleted");

      var createdPayload = entries[0].PayloadJson;
      await Assert.That(createdPayload).Contains("\"displayTitle\"");
      await Assert.That(createdPayload).DoesNotContain("internalScratch");
      await Assert.That(createdPayload).Contains("l***@knights.test");
      await Assert.That(createdPayload).DoesNotContain("raw-api-secret");
      await Assert.That(createdPayload).Contains("enc:v1:subject-g-42:");
      await Assert.That(entries[0].ActorId).IsEqualTo("u-admin");
      await Assert.That(entries[0].TraceId).IsEqualTo("tr-ef");
      await Assert.That(entries[0].Severity).IsEqualTo(AuditSeverity.Notice);

      var verification = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-42"));
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(3);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(3);
   }

   [Test]
   public async Task SaveChangesInterceptorFailsClosedForPersonalDataAndHashesWithoutRedactorOrProtector()
   {
      var clock = new DeterministicTimeProvider();
      var bareInterceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: null,
         protector: null,
         hasher: null,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      var inMemOptions = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseInMemoryDatabase("interceptor-fallback-" + Guid.NewGuid().ToString("N"))
         .AddInterceptors(bareInterceptor)
         .Options;

      await using var db = new TestAuditDbContext(inMemOptions);

      db.Guilds.Add(new TrackedGuildEntity
      {
         Id = Guid.CreateVersion7(clock.GetUtcNow()),
         GuildId = "g-bare",
         Title = "Bare",
         ContactEmail = "alice@example.com",
         ApiSecret = "top-secret",
         OwnerFullName = "Alice Doe"
      });

      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();
      await Assert.That(entry.PayloadJson).DoesNotContain("Alice Doe");
      await Assert.That(entry.PayloadJson).DoesNotContain("alice@example.com");
      await Assert.That(entry.PayloadJson).DoesNotContain("top-secret");
      await Assert.That(entry.PayloadJson).Contains("\"ownerFullName\":{\"before\":null,\"after\":\"***\"}");
   }
}
