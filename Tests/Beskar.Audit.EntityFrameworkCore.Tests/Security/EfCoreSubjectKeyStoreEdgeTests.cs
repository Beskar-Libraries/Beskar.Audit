using Beskar.Audit.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Security;

public sealed class EfCoreSubjectKeyStoreEdgeTests
{
   [Test]
   public async Task KeyStoreReturnedArrayIsNotZeroedInPlaceWhenSubjectIsShredded()
   {
      var clock = new DeterministicTimeProvider();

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

      using var store = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock);
      var activeKey = store.GetOrCreateKey("sub-in-flight");
      byte[] originalCopy = [.. activeKey];

      await Assert.That(store.ShredSubject("sub-in-flight")).IsTrue();
      await Assert.That(activeKey.SequenceEqual(originalCopy)).IsTrue();
   }

   [Test]
   public async Task SecondKeyStoreInstanceReflectsShreddingPerformedByAnotherPod()
   {
      var clock = new DeterministicTimeProvider();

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

      using var podA = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock);
      using var podB = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock);

      var key = podA.GetOrCreateKey("sub-cross-pod");
      await Assert.That(podB.TryGetKey("sub-cross-pod")).IsNotNull();
      await Assert.That(key.Length).IsEqualTo(32);

      await Assert.That(podA.ShredSubject("sub-cross-pod")).IsTrue();
      clock.Advance(TimeSpan.FromHours(1));

      await Assert.That(podB.TryGetKey("sub-cross-pod")).IsNull();
   }

   [Test]
   public async Task EmptyMasterKekArrayThrowsInsteadOfSilentlyDisablingEncryption()
   {
      var services = new ServiceCollection();
      var builder = services.AddBeskarAudit();

      await Assert.That(() => builder.AddEfCoreSubjectKeyStore<TestAuditDbContext>(masterKek32: []))
         .Throws<ArgumentException>();
   }
}
