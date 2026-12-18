using System.Globalization;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Interceptors;

public sealed class SaveChangesInterceptorEdgeTests
{
   [Test]
   public async Task NonPublicEntityPropertiesHonorPrivacyAttributes()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var interceptor = new BeskarAuditSaveChangesInterceptor(redactor: DefaultAuditRedactor.Instance);
      var options = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new EncapsulatedAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var entity = new EncapsulatedTrackedEntity
      {
         TenantId = "t-1",
         Slug = "item-1",
         OwnerEmail = "owner@example.com"
      };

      entity.SetSecrets("super-secret-token-value", "do-not-log-internal-note");
      db.Items.Add(entity);
      await db.SaveChangesAsync();

      var auditEntry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(auditEntry.PayloadJson).DoesNotContain("super-secret-token-value");
      await Assert.That(auditEntry.PayloadJson).DoesNotContain("do-not-log-internal-note");
   }

   [Test]
   public async Task FailedSaveChangesDoesNotLeaveOrphanedAuditEntriesOnSubsequentSave()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var interceptor = new BeskarAuditSaveChangesInterceptor(redactor: DefaultAuditRedactor.Instance);
      var options = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using (var setupDb = new EncapsulatedAuditDbContext(options))
      {
         await setupDb.Database.EnsureCreatedAsync();

         var existing = new EncapsulatedTrackedEntity
         {
            TenantId = "t-1",
            Slug = "unique-slug",
            OwnerEmail = "first@example.com"
         };

         existing.SetSecrets("tok-1", "note-1");
         setupDb.Items.Add(existing);
         await setupDb.SaveChangesAsync();
      }

      await using (var db = new EncapsulatedAuditDbContext(options))
      {
         var duplicate = new EncapsulatedTrackedEntity
         {
            TenantId = "t-1",
            Slug = "unique-slug",
            OwnerEmail = "second@example.com"
         };

         duplicate.SetSecrets("tok-2", "note-2");
         db.Items.Add(duplicate);

         await Assert.That(async () => await db.SaveChangesAsync()).Throws<DbUpdateException>();

         duplicate.Slug = "recovered-unique-slug";
         await db.SaveChangesAsync();
      }

      await using var verifyDb = new EncapsulatedAuditDbContext(options);
      var totalAuditEntries = await verifyDb.Set<AuditEntryEntity>().CountAsync();

      await Assert.That(totalAuditEntries).IsEqualTo(2);
   }

   [Test]
   public async Task DetachedEntityUpdateRecordsAuditEntry()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var interceptor = new BeskarAuditSaveChangesInterceptor(redactor: DefaultAuditRedactor.Instance);
      var options = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      int entityId;

      await using (var createDb = new EncapsulatedAuditDbContext(options))
      {
         await createDb.Database.EnsureCreatedAsync();

         var entity = new EncapsulatedTrackedEntity
         {
            TenantId = "t-1",
            Slug = "original-slug",
            OwnerEmail = "a@example.com"
         };

         entity.SetSecrets("tok", "note");
         createDb.Items.Add(entity);
         await createDb.SaveChangesAsync();
         entityId = entity.Id;
      }

      await using (var updateDb = new EncapsulatedAuditDbContext(options))
      {
         var detached = new EncapsulatedTrackedEntity
         {
            Id = entityId,
            TenantId = "t-1",
            Slug = "updated-slug",
            OwnerEmail = "b@example.com"
         };

         detached.SetSecrets("tok-2", "note-2");
         updateDb.Items.Update(detached);
         await updateDb.SaveChangesAsync();
      }

      await using var verifyDb = new EncapsulatedAuditDbContext(options);
      var updateCount = await verifyDb.Set<AuditEntryEntity>()
         .CountAsync(e => e.EventCode == "entity.encapsulatedtrackedentity.updated");

      await Assert.That(updateCount).IsEqualTo(1);
   }

   [Test]
   public async Task DeletingEntityAfterSubjectCryptoShreddingSucceeds()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var baseOptions = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<EncapsulatedAuditDbContext>(() => new EncapsulatedAuditDbContext(baseOptions));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      using var keyStore = new EfCoreAuditSubjectKeyStore<EncapsulatedAuditDbContext>(factory);
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var interceptor = new BeskarAuditSaveChangesInterceptor(
         redactor: DefaultAuditRedactor.Instance,
         protector: protector);

      var interceptedOptions = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      int entityId;

      await using (var createDb = new EncapsulatedAuditDbContext(interceptedOptions))
      {
         var entity = new EncapsulatedTrackedEntity
         {
            TenantId = "t-gdpr",
            Slug = "gdpr-user",
            OwnerEmail = "gdpr@example.com"
         };

         entity.SetSecrets("tok", "note");
         createDb.Items.Add(entity);
         await createDb.SaveChangesAsync();
         entityId = entity.Id;
      }

      await Assert.That(keyStore.ShredSubject("subject-t-gdpr")).IsTrue();

      await using var deleteDb = new EncapsulatedAuditDbContext(interceptedOptions);
      var toDelete = await deleteDb.Items.SingleAsync(e => e.Id == entityId);
      deleteDb.Items.Remove(toDelete);

      var affected = await deleteDb.SaveChangesAsync();

      await Assert.That(affected).IsGreaterThanOrEqualTo(1);
   }

   [Test]
   public async Task DatabaseGeneratedIdentityPrimaryKeyIsCapturedInAuditTargetId()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var interceptor = new BeskarAuditSaveChangesInterceptor(redactor: DefaultAuditRedactor.Instance);
      var options = new DbContextOptionsBuilder<EncapsulatedAuditDbContext>()
         .UseSqlite(connection)
         .AddInterceptors(interceptor)
         .Options;

      await using var db = new EncapsulatedAuditDbContext(options);
      await db.Database.EnsureCreatedAsync();

      var entity = new EncapsulatedTrackedEntity
      {
         TenantId = "t-id",
         Slug = "auto-id",
         OwnerEmail = "id@example.com"
      };

      entity.SetSecrets("tok", "note");
      db.Items.Add(entity);
      await db.SaveChangesAsync();

      var auditEntry = await db.Set<AuditEntryEntity>().SingleAsync();

      await Assert.That(entity.Id).IsGreaterThan(0);
      await Assert.That(auditEntry.TargetId).IsEqualTo(entity.Id.ToString(CultureInfo.InvariantCulture));
   }
}
