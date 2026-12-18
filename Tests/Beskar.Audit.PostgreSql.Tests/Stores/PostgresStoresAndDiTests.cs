using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.DependencyInjection;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests.Stores;

public sealed class PostgresStoresAndDiTests
{
   [Test]
   public async Task CopySinkAndReaderEnforceConstructorGuardsEmptyBatchNoOpAndFailClosedValidation()
   {
      await Assert.That(() => new PostgresCopyAuditSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new PostgresAuditReader(null!)).Throws<ArgumentNullException>();

      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_test");

      var sink = new PostgresCopyAuditSink(dataSource, new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "audit_logs",
         UseSnakeCaseColumnNames = true
      });

      await Assert.That(sink.CopyCommand).StartsWith("COPY \"audit\".\"audit_logs\" (\"id\",");
      await sink.WriteBatchAsync([]);
      await Assert.That(async () => await sink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();

      var readerNoHasher = new PostgresAuditReader(dataSource, hasher: null);
      using var signer = new HmacAuditCheckpointSigner("pg-test-secret-key-32-bytes-long", "k1");
      var scope = new AuditScopeKey("guild", "g-1");
      var now = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var fakeCp = new AuditCheckpoint(
         AuditCheckpointId.NewId(now),
         scope,
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         now,
         "k1",
         AuditCheckpointAlgorithm.HmacSha256,
         "AAAA");

      await Assert.That(async () => await readerNoHasher.CreateAndStoreCheckpointAsync(scope, signer))
         .Throws<InvalidOperationException>();
      await Assert.That(async () => await readerNoHasher.VerifyRangeFromCheckpointAsync(fakeCp, signer))
         .Throws<InvalidOperationException>();

      var readerWithHasher = new PostgresAuditReader(dataSource, hasher: Sha256AuditHasher.Instance);
      var invalidStart = await readerWithHasher.VerifyRangeFromCheckpointAsync(fakeCp, signer);
      await Assert.That(invalidStart.IsValid).IsFalse();
      await Assert.That(invalidStart.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);
   }

   [Test]
   public async Task PostgresBuilderExtensionsRegisterAllSinkAndReaderOverloads()
   {
      var connStringServices = new ServiceCollection();
      var builder1 = connStringServices.AddBeskarAudit();

      await Assert.That(() => builder1.AddPostgresCopySink("   ")).Throws<ArgumentException>();

      builder1.AddPostgresCopySink("Host=127.0.0.1;Database=beskar_test", o => o.UseSnakeCaseColumnNames = true, registerAsReader: true);

      await using (var provider1 = connStringServices.BuildServiceProvider())
      {
         await Assert.That(provider1.GetRequiredService<IAuditSink>()).IsTypeOf<PostgresCopyAuditSink>();
         await Assert.That(provider1.GetRequiredService<IAuditReader>()).IsTypeOf<PostgresAuditReader>();
         await Assert.That(provider1.GetRequiredService<IAuditPurgeable>()).IsTypeOf<PostgresAuditReader>();
         await Assert.That(provider1.GetRequiredService<IAuditCheckpointStore>()).IsTypeOf<PostgresAuditReader>();
      }

      await using var explicitDataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_explicit");

      var explicitServices = new ServiceCollection();
      explicitServices.AddBeskarAudit()
         .AddPostgresCopySink(explicitDataSource, registerAsReader: false)
         .AddPostgresReader(explicitDataSource);

      await using (var provider2 = explicitServices.BuildServiceProvider())
      {
         await Assert.That(provider2.GetRequiredService<IAuditSink>()).IsTypeOf<PostgresCopyAuditSink>();
         await Assert.That(provider2.GetRequiredService<IAuditReader>()).IsTypeOf<PostgresAuditReader>();
      }

      var diReaderServices = new ServiceCollection();
      diReaderServices.AddSingleton(explicitDataSource);
      diReaderServices.AddBeskarAudit().AddPostgresReader();

      await using var provider3 = diReaderServices.BuildServiceProvider();
      await Assert.That(provider3.GetRequiredService<IAuditReader>()).IsTypeOf<PostgresAuditReader>();
   }
}
