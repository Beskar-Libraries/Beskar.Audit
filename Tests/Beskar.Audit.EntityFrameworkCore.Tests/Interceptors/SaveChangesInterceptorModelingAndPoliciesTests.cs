using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Interceptors;

public sealed class SaveChangesInterceptorModelingAndPoliciesTests
{
   [Test]
   public async Task CompositePrimaryKeyEntityAuditsCreateUpdateAndDelete()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var item = new CompositeKeyTrackedEntity
      {
         TenantId = "t-comp",
         LocalKey = "k-1",
         Label = "Initial"
      };

      db.CompositeItems.Add(item);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      item.Label = "Renamed";
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      db.CompositeItems.Remove(item);
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);
      await Assert.That(entries[0].TargetId).IsEqualTo("t-comp:k-1");
      await Assert.That(entries[0].EventCode).IsEqualTo("entity.compositekeytrackedentity.created");
      await Assert.That(entries[1].EventCode).IsEqualTo("entity.compositekeytrackedentity.updated");
      await Assert.That(entries[2].EventCode).IsEqualTo("entity.compositekeytrackedentity.deleted");

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var labelChange = updateDoc.RootElement.GetProperty("changes").GetProperty("label");

      await Assert.That(labelChange.GetProperty("before").GetString()).IsEqualTo("Initial");
      await Assert.That(labelChange.GetProperty("after").GetString()).IsEqualTo("Renamed");
   }

   [Test]
   public async Task PartialStoreGeneratedCompositeKeyDefersCaptureUntilKeyPopulated()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var item = new PartialGeneratedCompositeKeyEntity
      {
         TenantId = "t-part",
         Description = "Generated composite key"
      };

      db.PartialCompositeItems.Add(item);
      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(item.GeneratedPart).IsEqualTo(77);
      await Assert.That(entry.TargetId).IsEqualTo("t-part:77");
      await Assert.That(entry.EventCode).IsEqualTo("entity.partialgeneratedcompositekeyentity.created");
   }

   [Test]
   public async Task PureShadowPropertyIsAuditedUsingCamelCasePolicyFallback()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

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
         Id = "c-shadow",
         ScopeName = "s-shadow",
         Slug = "slug-shadow",
         Title = "Shadow Host"
      };

      db.Clients.Add(client);
      db.Entry(client).Property("ShadowNote").CurrentValue = "shadow-initial";
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      db.Entry(client).Property("ShadowNote").CurrentValue = "shadow-updated";
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(2);

      using var createDoc = JsonDocument.Parse(entries[0].PayloadJson);
      var createShadow = createDoc.RootElement.GetProperty("changes").GetProperty("shadowNote");

      await Assert.That(createShadow.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(createShadow.GetProperty("after").GetString()).IsEqualTo("shadow-initial");

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var updateShadow = updateDoc.RootElement.GetProperty("changes").GetProperty("shadowNote");

      await Assert.That(updateShadow.GetProperty("before").GetString()).IsEqualTo("shadow-initial");
      await Assert.That(updateShadow.GetProperty("after").GetString()).IsEqualTo("shadow-updated");
      await Assert.That(updateDoc.RootElement.GetProperty("changedCount").GetInt32()).IsEqualTo(1);
   }

   [Test]
   public async Task ValueConvertedPropertyAuditsCreateAndUpdateUsingInvariantStringConversion()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var order = new TrackedOrderWithOwnedEntity
      {
         Id = "ord-1",
         TenantId = "t-ord",
         ContactCode = new TrackedEmailCode("ops@beskar.test"),
         ShippingAddress = new OwnedAddress { Street = "1 Main St", City = "Mandalore" }
      };

      db.Orders.Add(order);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(3));
      order.ContactCode = new TrackedEmailCode("billing@beskar.test");
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(2);

      using var createDoc = JsonDocument.Parse(entries[0].PayloadJson);
      var createCode = createDoc.RootElement.GetProperty("changes").GetProperty("contactCode");

      await Assert.That(createCode.GetProperty("after").GetString()).IsEqualTo("ops@beskar.test");

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var updateCode = updateDoc.RootElement.GetProperty("changes").GetProperty("contactCode");

      await Assert.That(updateCode.GetProperty("before").GetString()).IsEqualTo("ops@beskar.test");
      await Assert.That(updateCode.GetProperty("after").GetString()).IsEqualTo("billing@beskar.test");
   }

   [Test]
   public async Task OwnedEntityPropertiesAndOwnedOnlyUpdatesAreAuditedOnOwner()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var order = new TrackedOrderWithOwnedEntity
      {
         Id = "ord-owned",
         TenantId = "t-owned",
         ContactCode = new TrackedEmailCode("a@beskar.test"),
         ShippingAddress = new OwnedAddress { Street = "123 Main", City = "Berlin" }
      };

      db.Orders.Add(order);
      await db.SaveChangesAsync();

      var createdEntry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(createdEntry.TargetId).IsEqualTo("ord-owned");
      await Assert.That(createdEntry.EventCode).IsEqualTo("entity.trackedorderwithownedentity.created");
      await Assert.That(createdEntry.PayloadJson).Contains("123 Main");
      await Assert.That(createdEntry.PayloadJson).Contains("Berlin");

      using var createDoc = JsonDocument.Parse(createdEntry.PayloadJson);
      var createChanges = createDoc.RootElement.GetProperty("changes");

      await Assert.That(TryFindChange(createChanges, "street", out var createdStreet)).IsTrue();
      await Assert.That(createdStreet.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(createdStreet.GetProperty("after").GetString()).IsEqualTo("123 Main");

      await Assert.That(TryFindChange(createChanges, "city", out var createdCity)).IsTrue();
      await Assert.That(createdCity.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(createdCity.GetProperty("after").GetString()).IsEqualTo("Berlin");

      clock.Advance(TimeSpan.FromSeconds(2));
      order.ShippingAddress.Street = "456 Side";
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(2);
      await Assert.That(entries[1].TargetId).IsEqualTo("ord-owned");
      await Assert.That(entries[1].EventCode).IsEqualTo("entity.trackedorderwithownedentity.updated");

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var updateChanges = updateDoc.RootElement.GetProperty("changes");

      await Assert.That(TryFindChange(updateChanges, "street", out var updatedStreet)).IsTrue();
      await Assert.That(updatedStreet.GetProperty("before").GetString()).IsEqualTo("123 Main");
      await Assert.That(updatedStreet.GetProperty("after").GetString()).IsEqualTo("456 Side");
      await Assert.That(TryFindChange(updateChanges, "city", out _)).IsFalse();
      await Assert.That(updateDoc.RootElement.GetProperty("changedCount").GetInt32()).IsEqualTo(1);
   }

   [Test]
   public async Task InheritanceHierarchyHonorsBaseAndDerivedAttributesAndIgnoresUntrackedSiblings()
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

      var derived = new DerivedTrackedAuditEntity
      {
         Id = "der-1",
         TenantId = "t-hier",
         Name = "Base Name",
         BaseScratch = "base-ignored-value",
         BaseSecret = "top-base-secret",
         Code = "D-100",
         DerivedScratch = "derived-ignored-value"
      };

      db.HierarchyItems.Add(derived);
      db.Notes.Add(new UntrackedNoteEntity { Body = "untracked-sibling" });
      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entry.EventCode).IsEqualTo("entity.derivedtrackedauditentity.created");
      await Assert.That(entry.PayloadJson).Contains("\"baseTitle\"");
      await Assert.That(entry.PayloadJson).Contains("\"derivedCode\"");
      await Assert.That(entry.PayloadJson).Contains("[BASE-MASK]");
      await Assert.That(entry.PayloadJson).DoesNotContain("base-ignored-value");
      await Assert.That(entry.PayloadJson).DoesNotContain("derived-ignored-value");
      await Assert.That(entry.PayloadJson).DoesNotContain("top-base-secret");
      await Assert.That(entry.PayloadJson).DoesNotContain("untracked-sibling");
   }

   [Test]
   public async Task SoftDeleteRecordsUpdateDiffWhilePhysicalDeleteRecordsDeletedWithNullAfter()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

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
         Id = "c-soft",
         ScopeName = "s-soft",
         Slug = "soft-slug",
         Title = "Active"
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(10));
      var deletedAt = clock.GetUtcNow();
      client.IsDeleted = true;
      client.DeletedAtUtc = deletedAt;
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(10));
      db.Clients.Remove(client);
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);
      await Assert.That(entries[1].EventCode).IsEqualTo("entity.clientassignedtrackedentity.updated");
      await Assert.That(entries[2].EventCode).IsEqualTo("entity.clientassignedtrackedentity.deleted");

      using var softDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var softChanges = softDoc.RootElement.GetProperty("changes");

      await Assert.That(softChanges.GetProperty("isDeleted").GetProperty("before").GetBoolean()).IsFalse();
      await Assert.That(softChanges.GetProperty("isDeleted").GetProperty("after").GetBoolean()).IsTrue();
      await Assert.That(softChanges.GetProperty("deletedAtUtc").GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(softChanges.GetProperty("deletedAtUtc").GetProperty("after").GetDateTimeOffset()).IsEqualTo(deletedAt);

      using var hardDoc = JsonDocument.Parse(entries[2].PayloadJson);
      var hardTitle = hardDoc.RootElement.GetProperty("changes").GetProperty("title");

      await Assert.That(hardTitle.GetProperty("before").GetString()).IsEqualTo("Active");
      await Assert.That(hardTitle.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);
   }

   [Test]
   public async Task AuditRedactRemoveOmitsPropertyAndSkipsAuditWhenOnlyRemovedPropertyChanges()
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

      var client = new ClientAssignedTrackedEntity
      {
         Id = "c-rem",
         ScopeName = "s-rem",
         Slug = "rem-slug",
         Title = "Visible",
         RemovedSecret = "never-log-me",
         CustomMaskedSecret = "mask-me"
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.RemovedSecret = "changed-removed-secret";
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>().ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(1);
      await Assert.That(entries[0].PayloadJson).DoesNotContain("removedSecret");
      await Assert.That(entries[0].PayloadJson).DoesNotContain("never-log-me");
      await Assert.That(entries[0].PayloadJson).DoesNotContain("mask-me");
      await Assert.That(entries[0].PayloadJson).Contains("[MASKED]");
   }

   [Test]
   public async Task PersonalDataWithoutProtectorUsesRedactorWhenProvided()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         protector: null,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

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
         Id = "c-pd-red",
         ScopeName = "s-pd",
         Slug = "pd-red-slug",
         Title = "Redacted PD",
         PersonalEmail = "jane.doe@beskar.test"
      });

      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entry.PayloadJson).DoesNotContain("jane.doe@beskar.test");

      using var doc = JsonDocument.Parse(entry.PayloadJson);
      var afterEmail = doc.RootElement.GetProperty("changes").GetProperty("personalEmail").GetProperty("after").GetString();

      await Assert.That(afterEmail).IsEqualTo("***");
   }

   [Test]
   public async Task PersonalDataAfterShredSubjectWritesErasedPlaceholderOnUpdateAndDelete()
   {
      var clock = new DeterministicTimeProvider();

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var baseOptions = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<RichInterceptorDbContext>(() => new RichInterceptorDbContext(baseOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      using var keyStore = new EfCoreAuditSubjectKeyStore<RichInterceptorDbContext>(factory, timeProvider: clock);
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         protector: protector,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      var interceptedOptions = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var db = new RichInterceptorDbContext(interceptedOptions))
      {
         db.Clients.Add(new ClientAssignedTrackedEntity
         {
            Id = "c-shred",
            ScopeName = "s-shred",
            Slug = "shred-slug",
            Title = "Before Shred",
            PersonalEmail = "victim@beskar.test"
         });

         await db.SaveChangesAsync();
      }

      await Assert.That(keyStore.ShredSubject("subject-c-shred")).IsTrue();

      clock.Advance(TimeSpan.FromSeconds(5));

      await using (var db = new RichInterceptorDbContext(interceptedOptions))
      {
         var entity = await db.Clients.SingleAsync(c => c.Id == "c-shred");
         entity.PersonalEmail = "updated-after-shred@beskar.test";
         await db.SaveChangesAsync();

         clock.Advance(TimeSpan.FromSeconds(5));
         db.Clients.Remove(entity);
         await db.SaveChangesAsync();
      }

      await using var verifyDb = new RichInterceptorDbContext(baseOptions);
      var entries = await verifyDb.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);

      using var createDoc = JsonDocument.Parse(entries[0].PayloadJson);
      var createdCipher = createDoc.RootElement.GetProperty("changes").GetProperty("personalEmail").GetProperty("after").GetString();

      await Assert.That(protector.Unprotect("PersonalEmail", createdCipher)).IsEqualTo("[ERASED]");

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var updateEmail = updateDoc.RootElement.GetProperty("changes").GetProperty("personalEmail");

      await Assert.That(updateEmail.GetProperty("before").GetString()).IsEqualTo("[ERASED]");
      await Assert.That(updateEmail.GetProperty("after").GetString()).IsEqualTo("[ERASED]");
      await Assert.That(entries[1].PayloadJson).DoesNotContain("victim@beskar.test");
      await Assert.That(entries[1].PayloadJson).DoesNotContain("updated-after-shred@beskar.test");

      using var deleteDoc = JsonDocument.Parse(entries[2].PayloadJson);
      var deleteEmail = deleteDoc.RootElement.GetProperty("changes").GetProperty("personalEmail");

      await Assert.That(deleteEmail.GetProperty("before").GetString()).IsEqualTo("[ERASED]");
      await Assert.That(deleteEmail.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);
   }

   [Test]
   public async Task AuditHashFallbackComputesExpectedSha256ForShortAndLargePooledStrings()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: null,
         protector: null,
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var shortValue = "short-secret-token";
      var longValue = new string('X', 400);

      var client = new ClientAssignedTrackedEntity
      {
         Id = "c-hash",
         ScopeName = "s-hash",
         Slug = "hash-slug",
         Title = "Hash Test",
         HashedToken = shortValue
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.HashedToken = longValue;
      await db.SaveChangesAsync();

      var expectedShort = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(shortValue)));
      var expectedLong = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(longValue)));

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      using var createDoc = JsonDocument.Parse(entries[0].PayloadJson);
      var createHash = createDoc.RootElement.GetProperty("changes").GetProperty("hashedToken").GetProperty("after").GetString();

      using var updateDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var updateToken = updateDoc.RootElement.GetProperty("changes").GetProperty("hashedToken");

      await Assert.That(createHash).IsEqualTo(expectedShort);
      await Assert.That(updateToken.GetProperty("before").GetString()).IsEqualTo(expectedShort);
      await Assert.That(updateToken.GetProperty("after").GetString()).IsEqualTo(expectedLong);
   }

   [Test]
   public async Task ByteArrayUsesBase64AndValueEqualityToSuppressNoOpDiffs()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      byte[] initialBytes = [1, 2, 3, 4];

      var client = new ClientAssignedTrackedEntity
      {
         Id = "c-bin",
         ScopeName = "s-bin",
         Slug = "bin-slug",
         Title = "Binary",
         BinaryPayload = initialBytes
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.BinaryPayload = [1, 2, 3, 4];
      client.Title = "Binary Updated";
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      byte[] updatedBytes = [9, 8, 7];
      client.BinaryPayload = updatedBytes;
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);

      using var createDoc = JsonDocument.Parse(entries[0].PayloadJson);
      var createdBase64 = createDoc.RootElement.GetProperty("changes").GetProperty("binaryPayload").GetProperty("after").GetString();
      await Assert.That(createdBase64).IsEqualTo(Convert.ToBase64String(initialBytes));

      using var sameBytesDoc = JsonDocument.Parse(entries[1].PayloadJson);
      var sameBytesChanges = sameBytesDoc.RootElement.GetProperty("changes");
      await Assert.That(sameBytesChanges.TryGetProperty("binaryPayload", out _)).IsFalse();
      await Assert.That(sameBytesChanges.TryGetProperty("title", out _)).IsTrue();

      using var diffBytesDoc = JsonDocument.Parse(entries[2].PayloadJson);
      var diffBinary = diffBytesDoc.RootElement.GetProperty("changes").GetProperty("binaryPayload");
      await Assert.That(diffBinary.GetProperty("before").GetString()).IsEqualTo(Convert.ToBase64String(initialBytes));
      await Assert.That(diffBinary.GetProperty("after").GetString()).IsEqualTo(Convert.ToBase64String(updatedBytes));
   }

   [Test]
   public async Task DoubleAndFloatNonFiniteValuesSerializeAsStringsWhileFiniteValuesSerializeAsNumbers()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      var inMemOptions = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseInMemoryDatabase("interceptor-nonfinite-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture))
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(inMemOptions);

      var client = new ClientAssignedTrackedEntity
      {
         Id = "c-flt",
         ScopeName = "s-flt",
         Slug = "flt-slug",
         Title = "Floats",
         MetricDouble = double.NaN,
         MetricFloat = float.PositiveInfinity
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.MetricDouble = double.NegativeInfinity;
      client.MetricFloat = float.NaN;
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.MetricDouble = 12.5d;
      client.MetricFloat = 3.25f;
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);

      using var d0 = JsonDocument.Parse(entries[0].PayloadJson);
      var c0 = d0.RootElement.GetProperty("changes");
      await Assert.That(c0.GetProperty("metricDouble").GetProperty("after").GetString()).IsEqualTo("NaN");
      await Assert.That(c0.GetProperty("metricFloat").GetProperty("after").GetString()).IsEqualTo("Infinity");

      using var d1 = JsonDocument.Parse(entries[1].PayloadJson);
      var c1 = d1.RootElement.GetProperty("changes");
      await Assert.That(c1.GetProperty("metricDouble").GetProperty("after").GetString()).IsEqualTo("-Infinity");
      await Assert.That(c1.GetProperty("metricFloat").GetProperty("after").GetString()).IsEqualTo("NaN");

      using var d2 = JsonDocument.Parse(entries[2].PayloadJson);
      var c2 = d2.RootElement.GetProperty("changes");
      await Assert.That(c2.GetProperty("metricDouble").GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Number);
      await Assert.That(c2.GetProperty("metricDouble").GetProperty("after").GetDouble()).IsEqualTo(12.5d);
      await Assert.That(c2.GetProperty("metricFloat").GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Number);
      await Assert.That(c2.GetProperty("metricFloat").GetProperty("after").GetSingle()).IsEqualTo(3.25f);
   }

   [Test]
   public async Task NullTransitionsSerializeBeforeAndAfterAccurately()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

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
         Id = "c-null",
         ScopeName = "s-null",
         Slug = "null-slug",
         Title = "Nulls",
         NullableNote = null
      };

      db.Clients.Add(client);
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.NullableNote = "now-populated";
      await db.SaveChangesAsync();

      clock.Advance(TimeSpan.FromSeconds(2));
      client.NullableNote = null;
      await db.SaveChangesAsync();

      var entries = await db.Set<AuditEntryEntity>()
         .OrderBy(e => e.OccurredAtUtcTicks)
         .ToListAsync();

      await Assert.That(entries.Count).IsEqualTo(3);

      using var d1 = JsonDocument.Parse(entries[1].PayloadJson);
      var toValue = d1.RootElement.GetProperty("changes").GetProperty("nullableNote");
      await Assert.That(toValue.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(toValue.GetProperty("after").GetString()).IsEqualTo("now-populated");

      using var d2 = JsonDocument.Parse(entries[2].PayloadJson);
      var toNull = d2.RootElement.GetProperty("changes").GetProperty("nullableNote");
      await Assert.That(toNull.GetProperty("before").GetString()).IsEqualTo("now-populated");
      await Assert.That(toNull.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);
   }

   [Test]
   public async Task DetachedUpdateDiffSetsBeforeNullAndExcludesPrimaryKey()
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

      await using (var createDb = new RichInterceptorDbContext(options))
      {
         await createDb.Database.EnsureCreatedAsync();

         createDb.Clients.Add(new ClientAssignedTrackedEntity
         {
            Id = "c-det",
            ScopeName = "s-det",
            Slug = "det-slug",
            Title = "Original Title",
            RemovedSecret = "removed"
         });

         await createDb.SaveChangesAsync();
      }

      clock.Advance(TimeSpan.FromSeconds(5));

      await using (var updateDb = new RichInterceptorDbContext(options))
      {
         var detached = new ClientAssignedTrackedEntity
         {
            Id = "c-det",
            ScopeName = "s-det",
            Slug = "det-slug",
            Title = "Detached Updated Title",
            RemovedSecret = "removed-2"
         };

         updateDb.Clients.Update(detached);
         await updateDb.SaveChangesAsync();
      }

      await using var verifyDb = new RichInterceptorDbContext(options);
      var updateEntry = await verifyDb.Set<AuditEntryEntity>()
         .SingleAsync(e => e.EventCode == "entity.clientassignedtrackedentity.updated");

      using var doc = JsonDocument.Parse(updateEntry.PayloadJson);
      var changes = doc.RootElement.GetProperty("changes");

      await Assert.That(changes.TryGetProperty("id", out _)).IsFalse();
      await Assert.That(changes.TryGetProperty("removedSecret", out _)).IsFalse();
      await Assert.That(changes.GetProperty("title").GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(changes.GetProperty("title").GetProperty("after").GetString()).IsEqualTo("Detached Updated Title");

      var counted = 0;

      foreach (var prop in changes.EnumerateObject())
      {
         await Assert.That(prop.Value.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
         counted++;
      }

      await Assert.That(doc.RootElement.GetProperty("changedCount").GetInt32()).IsEqualTo(counted);
   }

   [Test]
   public async Task MultipleContextEnrichersComposeAllContextFieldsInOrder()
   {
      var clock = new DeterministicTimeProvider();
      var operationId = AuditOperationId.NewId(clock.GetUtcNow());

      var enricher1 = new CustomContextEnricher
      {
         ActorId = "actor-first",
         TraceId = "trace-1",
         CorrelationId = "corr-1",
         OperationId = operationId
      };

      var enricher2 = new CustomContextEnricher
      {
         ActorId = "actor-override",
         ClientIp = "203.0.113.9",
         UserAgent = "BeskarClient/11.0"
      };

      var interceptor = new BeskarAuditSaveChangesInterceptor(
         enrichers: [enricher1, enricher2],
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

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
         Id = "c-enr",
         ScopeName = "s-enr",
         Slug = "enr-slug",
         Title = "Enriched"
      });

      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entry.ActorId).IsEqualTo("actor-override");
      await Assert.That(entry.TraceId).IsEqualTo("trace-1");
      await Assert.That(entry.CorrelationId).IsEqualTo("corr-1");
      await Assert.That(entry.OperationId).IsEqualTo(operationId.Value);
      await Assert.That(entry.ClientIp).IsEqualTo("203.0.113.9");
      await Assert.That(entry.UserAgent).IsEqualTo("BeskarClient/11.0");
   }

   [Test]
   public async Task DefaultInterfaceSubjectAndCategoryFallBackToTargetIdAndScopeType()
   {
      var clock = new DeterministicTimeProvider();
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         options: new EfCoreAuditInterceptorOptions { TimeProvider = clock });

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<RichInterceptorDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new RichInterceptorDbContext(options);
      await db.Database.EnsureCreatedAsync();

      db.CompositeItems.Add(new CompositeKeyTrackedEntity
      {
         TenantId = "t-fb",
         LocalKey = "k-fb",
         Label = "Fallback Check"
      });

      await db.SaveChangesAsync();

      var entry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entry.SubjectId).IsEqualTo("t-fb:k-fb");
      await Assert.That(entry.Category).IsEqualTo("tenant");
   }

   private static bool TryFindChange(JsonElement container, string leafPropertyName, out JsonElement change)
   {
      foreach (var property in container.EnumerateObject())
      {
         if (property.Value.ValueKind != JsonValueKind.Object)
         {
            continue;
         }

         if (property.Value.TryGetProperty("before", out _) && property.Value.TryGetProperty("after", out _))
         {
            if (property.Name.EndsWith(leafPropertyName, StringComparison.OrdinalIgnoreCase))
            {
               change = property.Value;
               return true;
            }

            continue;
         }

         if (TryFindChange(property.Value, leafPropertyName, out change))
         {
            return true;
         }
      }

      change = default;
      return false;
   }
}
