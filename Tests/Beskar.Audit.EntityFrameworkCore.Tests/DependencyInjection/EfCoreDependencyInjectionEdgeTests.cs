using System.Globalization;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.EntityFrameworkCore.Tests.DependencyInjection;

public sealed class EfCoreDependencyInjectionEdgeTests
{
   [Test]
   public async Task DuplicateAddEfCoreFactorySinkDeduplicatesIAuditSinkAndReplacesOptions()
   {
      var dbName = "di-dup-factory-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var services = new ServiceCollection();
      services.AddDbContextFactory<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));

      services.AddBeskarAudit()
         .AddEfCoreFactorySink<TestAuditDbContext>(o => o.EnableOutbox = false)
         .AddEfCoreFactorySink<TestAuditDbContext>(o => o.EnableOutbox = true);

      await using var provider = services.BuildServiceProvider();
      var sinks = provider.GetServices<IAuditSink>().ToArray();

      await Assert.That(sinks.Length).IsEqualTo(1);
      await Assert.That(sinks[0]).IsTypeOf<EfCoreFactoryAuditSink<TestAuditDbContext>>();

      await sinks[0].WriteAsync(TestRecordFactory.Create(DateTimeOffset.UtcNow, eventCode: "dup.factory"));

      var factory = provider.GetRequiredService<IDbContextFactory<TestAuditDbContext>>();
      await using var verifyDb = factory.CreateDbContext();

      await Assert.That(await verifyDb.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(1);
      await Assert.That(await verifyDb.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task DuplicateAddEfCoreScopedSinkDeduplicatesIAuditSinkAndReplacesOptions()
   {
      var dbName = "di-dup-scoped-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var services = new ServiceCollection();
      services.AddDbContext<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));

      services.AddBeskarAudit()
         .AddEfCoreScopedSink<TestAuditDbContext>(o =>
         {
            o.AutoSaveChanges = false;
            o.EnableOutbox = false;
         })
         .AddEfCoreScopedSink<TestAuditDbContext>(o =>
         {
            o.AutoSaveChanges = true;
            o.EnableOutbox = true;
         });

      await using var provider = services.BuildServiceProvider(
         new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });

      using var scope = provider.CreateScope();
      var sinks = scope.ServiceProvider.GetServices<IAuditSink>().ToArray();

      await Assert.That(sinks.Length).IsEqualTo(1);
      await Assert.That(sinks[0]).IsTypeOf<EfCoreAuditSink<TestAuditDbContext>>();

      await sinks[0].WriteAsync(TestRecordFactory.Create(DateTimeOffset.UtcNow, eventCode: "dup.scoped"));

      var db = scope.ServiceProvider.GetRequiredService<TestAuditDbContext>();

      await Assert.That(await db.Set<AuditEntryEntity>().CountAsync()).IsEqualTo(1);
      await Assert.That(await db.Set<AuditOutboxEntity>().CountAsync()).IsEqualTo(1);
   }

   [Test]
   public async Task AddEfCoreFactorySinkWithRegisterAsReaderFalseDoesNotRegisterReaderInterfaces()
   {
      var dbName = "di-noreader-factory-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var services = new ServiceCollection();
      services.AddDbContextFactory<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));

      services.AddBeskarAudit()
         .AddEfCoreFactorySink<TestAuditDbContext>(registerAsReader: false);

      await using var provider = services.BuildServiceProvider();

      await Assert.That(provider.GetService<IAuditSink>()).IsTypeOf<EfCoreFactoryAuditSink<TestAuditDbContext>>();
      await Assert.That(provider.GetService<IAuditReader>()).IsNull();
      await Assert.That(provider.GetService<IAuditPurgeable>()).IsNull();
      await Assert.That(provider.GetService<IAuditCheckpointStore>()).IsNull();
   }

   [Test]
   public async Task AddEfCoreScopedSinkWithRegisterAsReaderFalseDoesNotRegisterReaderInterfaces()
   {
      var dbName = "di-noreader-scoped-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var services = new ServiceCollection();
      services.AddDbContext<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));

      services.AddBeskarAudit()
         .AddEfCoreScopedSink<TestAuditDbContext>(registerAsReader: false);

      await using var provider = services.BuildServiceProvider(
         new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });

      using var scope = provider.CreateScope();

      await Assert.That(scope.ServiceProvider.GetService<IAuditSink>()).IsTypeOf<EfCoreAuditSink<TestAuditDbContext>>();
      await Assert.That(scope.ServiceProvider.GetService<IAuditReader>()).IsNull();
      await Assert.That(scope.ServiceProvider.GetService<IAuditPurgeable>()).IsNull();
      await Assert.That(scope.ServiceProvider.GetService<IAuditCheckpointStore>()).IsNull();
   }

   [Test]
   public async Task AddEfCoreSubjectKeyStoreCopiesMasterKekDefensivelyAndSupportsRawNullMode()
   {
      var dbName = "di-keystore-copy-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var services = new ServiceCollection();
      services.AddDbContextFactory<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));

      var kekOriginal = Enumerable.Range(5, 32).Select(static i => (byte)i).ToArray();
      byte[] kekMutable = [.. kekOriginal];

      services.AddBeskarAudit()
         .AddEfCoreSubjectKeyStore<TestAuditDbContext>(kekMutable);

      Array.Clear(kekMutable);

      await using (var provider = services.BuildServiceProvider())
      {
         var store = provider.GetRequiredService<IAuditSubjectKeyStore>();
         var key = store.GetOrCreateKey("sub-di-copy");

         await Assert.That(key.Length).IsEqualTo(32);

         var factory = provider.GetRequiredService<IDbContextFactory<TestAuditDbContext>>();
         await using var db = factory.CreateDbContext();
         var entity = await db.Set<AuditSubjectKeyEntity>().SingleAsync(k => k.SubjectId == "sub-di-copy");

         await Assert.That(entity.KeyBytes!.Length).IsEqualTo(60);
      }

      var rawServices = new ServiceCollection();
      rawServices.AddDbContextFactory<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName + "-raw"));
      rawServices.AddBeskarAudit()
         .AddEfCoreSubjectKeyStore<TestAuditDbContext>(masterKek32: null);

      await using var rawProvider = rawServices.BuildServiceProvider();
      var rawStore = rawProvider.GetRequiredService<IAuditSubjectKeyStore>();
      var rawKey = rawStore.GetOrCreateKey("sub-di-raw");

      await Assert.That(rawKey.Length).IsEqualTo(32);
   }
}
