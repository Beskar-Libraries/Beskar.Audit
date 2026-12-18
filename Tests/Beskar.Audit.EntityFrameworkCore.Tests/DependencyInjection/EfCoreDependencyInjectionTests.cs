using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Sinks.Memory;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.EntityFrameworkCore.Tests.DependencyInjection;

public sealed class EfCoreDependencyInjectionTests
{
   [Test]
   public async Task EfCoreBuilderExtensionsRegisterFactoryScopedReaderKeyStoreInterceptorAndOutbox()
   {
      var dbName = "ef-di-" + Guid.NewGuid().ToString("N");
      var services = new ServiceCollection();
      services.AddDbContextFactory<TestAuditDbContext>((sp, o) =>
      {
         o.UseInMemoryDatabase(dbName);
         o.AddInterceptors(sp.GetRequiredService<BeskarAuditSaveChangesInterceptor>());
      });

      var kek = Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray();
      var relayTarget = new InMemoryAuditSink();

      var builder = services.AddBeskarAudit()
         .AddEfCoreFactorySink<TestAuditDbContext>(o => o.EnableOutbox = true, registerAsReader: true)
         .AddEfCoreSubjectKeyStore<TestAuditDbContext>(kek)
         .UseCryptoShredding()
         .AddEfCoreSaveChangesInterceptor(o => o.EnableOutbox = true)
         .AddEfCoreOutboxRelay<TestAuditDbContext>(relayTarget, o => o.BatchSize = 50);

      await Assert.That(() => builder.AddEfCoreSubjectKeyStore<TestAuditDbContext>(new byte[8]))
         .Throws<ArgumentException>();

      await using var provider = services.BuildServiceProvider();

      await Assert.That(provider.GetRequiredService<IAuditSink>()).IsTypeOf<EfCoreFactoryAuditSink<TestAuditDbContext>>();
      await Assert.That(provider.GetRequiredService<IAuditReader>()).IsTypeOf<EfCoreAuditReader<TestAuditDbContext>>();
      await Assert.That(provider.GetRequiredService<IAuditPurgeable>()).IsTypeOf<EfCoreAuditReader<TestAuditDbContext>>();
      await Assert.That(provider.GetRequiredService<IAuditCheckpointStore>()).IsTypeOf<EfCoreAuditReader<TestAuditDbContext>>();
      await Assert.That(provider.GetRequiredService<IAuditSubjectKeyStore>()).IsTypeOf<EfCoreAuditSubjectKeyStore<TestAuditDbContext>>();
      await Assert.That(provider.GetRequiredService<BeskarAuditSaveChangesInterceptor>()).IsNotNull();
      await Assert.That(provider.GetRequiredService<EfCoreAuditOutboxRelay<TestAuditDbContext>>()).IsNotNull();

      var scopedServices = new ServiceCollection();
      scopedServices.AddDbContext<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName + "-scoped"));
      scopedServices.AddBeskarAudit()
         .AddEfCoreScopedSink<TestAuditDbContext>(o => o.AutoSaveChanges = false, registerAsReader: true);

      await using var scopedProvider = scopedServices.BuildServiceProvider();
      using var scope = scopedProvider.CreateScope();

      await Assert.That(scope.ServiceProvider.GetRequiredService<IAuditSink>()).IsTypeOf<EfCoreAuditSink<TestAuditDbContext>>();
      await Assert.That(scope.ServiceProvider.GetRequiredService<IAuditReader>()).IsTypeOf<EfCoreAuditReader<TestAuditDbContext>>();
   }

   [Test]
   public async Task ScopedSinkAndReaderResolveRecorderAndHydratedReaderWithValidateScopesEnabled()
   {
      var dbName = "ef-di-validated-" + Guid.NewGuid().ToString("N");
      var services = new ServiceCollection();

      services.AddDbContext<TestAuditDbContext>(o => o.UseInMemoryDatabase(dbName));
      services.AddBeskarAudit()
         .AddEfCoreScopedSink<TestAuditDbContext>(o => o.AutoSaveChanges = false, registerAsReader: true);

      await using var provider = services.BuildServiceProvider(
         new ServiceProviderOptions
         {
            ValidateScopes = true,
            ValidateOnBuild = true
         });

      using var scope = provider.CreateScope();
      var db = scope.ServiceProvider.GetRequiredService<TestAuditDbContext>();
      var recorder = scope.ServiceProvider.GetRequiredService<IAuditRecorder>();
      var hydratedReader = scope.ServiceProvider.GetRequiredService<IAuditHydratedReader>();

      await recorder.RecordRawAsync(
         eventCode: "scoped.validated",
         category: "ops",
         severity: AuditSeverity.Info,
         scopeType: "guild",
         scopeId: "g-1",
         message: "Validated inside scope");

      await db.SaveChangesAsync();

      var page = await hydratedReader.QueryHydratedPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1"
      });

      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(page.Items[0].EventCode).IsEqualTo("scoped.validated");
   }
}
