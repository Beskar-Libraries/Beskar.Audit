using System.Security.Cryptography;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Security;

public sealed class EfCoreSubjectKeyStoreTests
{
   [Test]
   public async Task SubjectKeyStoreSupportsRawDekMasterKekWrappingFailClosedTamperShreddingAndDispose()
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

      await Assert.That(() => new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, new byte[16]))
         .Throws<ArgumentException>();

      using (var rawStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, timeProvider: clock))
      {
         var dek1 = rawStore.GetOrCreateKey("sub-raw");
         var dek2 = rawStore.GetOrCreateKey("sub-raw");

         await Assert.That(dek1.Length).IsEqualTo(32);
         await Assert.That(dek1.SequenceEqual(dek2)).IsTrue();
         await Assert.That(rawStore.TryGetKey("sub-raw")!.SequenceEqual(dek1)).IsTrue();
         await Assert.That(rawStore.TryGetKey("sub-unknown")).IsNull();
         await Assert.That(rawStore.TryGetKey("   ")).IsNull();
         await Assert.That(rawStore.ShredSubject("   ")).IsFalse();
      }

      var kekA = Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray();
      var kekB = Enumerable.Range(100, 32).Select(static i => (byte)i).ToArray();

      byte[] unwrappedDek;

      using (var wrappedWriter = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekA, clock))
      {
         unwrappedDek = [.. wrappedWriter.GetOrCreateKey("sub-kek")];
      }

      await using (var inspectDb = factory.CreateDbContext())
      {
         var entity = await inspectDb.Set<AuditSubjectKeyEntity>().SingleAsync(k => k.SubjectId == "sub-kek");
         await Assert.That(entity.KeyBytes!.Length).IsEqualTo(12 + 16 + 32);
         await Assert.That(entity.KeyBytes.SequenceEqual(unwrappedDek)).IsFalse();
      }

      using (var wrappedReader = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekA, clock))
      {
         var reloaded = wrappedReader.TryGetKey("sub-kek");
         await Assert.That(reloaded).IsNotNull();
         await Assert.That(reloaded!.SequenceEqual(unwrappedDek)).IsTrue();
      }

      using (var wrongKekReader = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekB, clock))
      {
         await Assert.That(() => wrongKekReader.TryGetKey("sub-kek")).Throws<CryptographicException>();
      }

      await using (var corruptDb = factory.CreateDbContext())
      {
         corruptDb.Set<AuditSubjectKeyEntity>().Add(new AuditSubjectKeyEntity
         {
            SubjectId = "sub-truncated",
            KeyBytes = [1, 2, 3, 4],
            CreatedAtUtcTicks = clock.GetUtcNow().UtcTicks
         });

         await corruptDb.SaveChangesAsync();
      }

      using (var truncatedReader = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekA, clock))
      {
         await Assert.That(() => truncatedReader.TryGetKey("sub-truncated")).Throws<CryptographicException>();
         await Assert.That(truncatedReader.ShredSubject("sub-kek")).IsTrue();
         await Assert.That(truncatedReader.ShredSubject("sub-kek")).IsFalse();
         await Assert.That(truncatedReader.TryGetKey("sub-kek")).IsNull();
         await Assert.That(() => truncatedReader.GetOrCreateKey("sub-kek")).Throws<InvalidOperationException>();
      }

      var disposedStore = new EfCoreAuditSubjectKeyStore<TestAuditDbContext>(factory, kekA, clock);
      disposedStore.Dispose();
      disposedStore.Dispose();

      await Assert.That(() => disposedStore.GetOrCreateKey("sub-after")).Throws<ObjectDisposedException>();
      await Assert.That(() => disposedStore.TryGetKey("sub-after")).Throws<ObjectDisposedException>();
      await Assert.That(() => disposedStore.ShredSubject("sub-after")).Throws<ObjectDisposedException>();
   }
}
