using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.DependencyInjection;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Beskar.Audit.PostgreSql.Tests.Helpers;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests.Stores;

public sealed class PostgresStoresPagingAndDiComprehensiveTests
{
   private static readonly DateTimeOffset BaseUtc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   public async Task CopySinkWriteBatchAsyncThrowsOnNullElementBeforeOpeningConnection()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=beskar_offline");
      var sink = new PostgresCopyAuditSink(dataSource);
      var validRecord = CreateRecord(BaseUtc, "copy.ok");

      await Assert.That(async () => await sink.WriteBatchAsync([validRecord, null!])).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task CopySinkCopyCommandReflectsDefaultAndCustomSchemaOptions()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_test");

      var defaultSink = new PostgresCopyAuditSink(dataSource);
      var customSink = new PostgresCopyAuditSink(dataSource, new PostgresAuditSchemaOptions
      {
         Schema = "sec",
         EntriesTableName = "events",
         UseSnakeCaseColumnNames = true
      });

      await Assert.That(defaultSink.CopyCommand).StartsWith("COPY \"AuditLogs\" (\"Id\", \"OccurredAtUtcTicks\",");
      await Assert.That(defaultSink.CopyCommand).EndsWith("FROM STDIN (FORMAT BINARY)");
      await Assert.That(customSink.CopyCommand).StartsWith("COPY \"sec\".\"events\" (\"id\", \"occurred_at_utc_ticks\",");
      await Assert.That(customSink.CopyCommand).EndsWith("FROM STDIN (FORMAT BINARY)");
   }

   [Test]
   public async Task AuditReaderQueryAsyncAndQueryPageAsyncAndCountAsyncGuardNullQuery()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=beskar_offline");
      var reader = new PostgresAuditReader(dataSource);

      await Assert.That(async () =>
      {
         await foreach (var _ in reader.QueryAsync(null!))
         {
         }
      }).Throws<ArgumentNullException>();

      await Assert.That(async () => await reader.QueryPageAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.CountAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditReaderCheckpointAndPurgeMethodsGuardNullArguments()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=beskar_offline");
      var reader = new PostgresAuditReader(dataSource);
      var scope = new AuditScopeKey("guild", "g-1");
      using var signer = new HmacAuditCheckpointSigner("pg-reader-guard-secret-32-bytes!", "k-rg");

      var cp = PostgresChainVerificationHelper.CreateCheckpoint(
         scope,
         AuditSequenceNumber.First,
         AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture),
         signer,
         Sha256AuditHasher.Instance,
         BaseUtc);

      await Assert.That(async () => await reader.VerifyChainWithLatestCheckpointAsync(scope, null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.VerifyRangeFromCheckpointAsync(null!, signer)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.VerifyRangeFromCheckpointAsync(cp, null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.CreateAndStoreCheckpointAsync(scope, null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.SaveCheckpointAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.PurgeExpiredAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditReaderVerifyRangeFromCheckpointRejectsMismatchedEndCheckpointScopeOffline()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=beskar_offline");
      var hasher = Sha256AuditHasher.Instance;
      var reader = new PostgresAuditReader(dataSource, hasher: hasher);
      using var signer = new HmacAuditCheckpointSigner("pg-end-scope-mismatch-32-bytes!!", "k-es");

      var startScope = new AuditScopeKey("guild", "g-start");
      var endScope = new AuditScopeKey("guild", "g-other");
      var hash1 = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);
      var hash2 = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture);

      var startCp = PostgresChainVerificationHelper.CreateCheckpoint(startScope, new AuditSequenceNumber(2), hash1, signer, hasher, BaseUtc);
      var endCp = PostgresChainVerificationHelper.CreateCheckpoint(endScope, new AuditSequenceNumber(5), hash2, signer, hasher, BaseUtc.AddMinutes(1));

      var result = await reader.VerifyRangeFromCheckpointAsync(startCp, signer, endCp);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(2));
      await Assert.That(result.HeadHash).IsEqualTo(hash1);
   }

   [Test]
   public async Task PagingGuardsNullArgumentsAndHandlesEmptyAndNegativeLimit()
   {
      var stub = new StubAuditReader([]);

      await Assert.That(async () => await PostgresAuditPaging.QueryPageAsync(null!, new AuditQuery())).Throws<ArgumentNullException>();
      await Assert.That(async () => await PostgresAuditPaging.QueryPageAsync(stub, null!)).Throws<ArgumentNullException>();

      var emptyPage = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = -5 });

      await Assert.That(emptyPage.Items.Count).IsEqualTo(0);
      await Assert.That(emptyPage.HasMore).IsFalse();
      await Assert.That(emptyPage.NextCursor).IsNull();
      await Assert.That(stub.LastQuery!.Limit).IsEqualTo(51);
   }

   [Test]
   public async Task PagingPropagatesAllQueryFiltersZeroesOffsetWhenCursorPresentAndHonorsCancellation()
   {
      var r1 = CreateRecord(BaseUtc, "ev.1");
      var r2 = CreateRecord(BaseUtc.AddSeconds(1), "ev.2");
      var stub = new StubAuditReader([r1, r2]);
      var opId = AuditOperationId.NewId(BaseUtc);
      var cursor = AuditCursor.From(BaseUtc, r1.Id);

      var queryWithCursor = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-1",
         TargetId = "t-1",
         SubjectId = "s-1",
         Category = "security",
         EventCodes = ["ev.1", "ev.2"],
         MinSeverity = AuditSeverity.Warning,
         FromUtc = BaseUtc.AddHours(-1),
         ToUtc = BaseUtc.AddHours(1),
         OperationId = opId,
         SearchText = "needle",
         SortDirection = AuditSortDirection.Ascending,
         Offset = 40,
         Cursor = cursor,
         Limit = 1
      };

      var page = await PostgresAuditPaging.QueryPageAsync(stub, queryWithCursor);

      await Assert.That(page.HasMore).IsTrue();
      await Assert.That(stub.LastQuery!.ScopeType).IsEqualTo("guild");
      await Assert.That(stub.LastQuery.ScopeId).IsEqualTo("g-1");
      await Assert.That(stub.LastQuery.ActorId).IsEqualTo("u-1");
      await Assert.That(stub.LastQuery.TargetId).IsEqualTo("t-1");
      await Assert.That(stub.LastQuery.SubjectId).IsEqualTo("s-1");
      await Assert.That(stub.LastQuery.Category).IsEqualTo("security");
      await Assert.That(stub.LastQuery.EventCodes).IsEquivalentTo(["ev.1", "ev.2"]);
      await Assert.That(stub.LastQuery.MinSeverity).IsEqualTo(AuditSeverity.Warning);
      await Assert.That(stub.LastQuery.FromUtc).IsEqualTo(queryWithCursor.FromUtc);
      await Assert.That(stub.LastQuery.ToUtc).IsEqualTo(queryWithCursor.ToUtc);
      await Assert.That(stub.LastQuery.OperationId).IsEqualTo(opId);
      await Assert.That(stub.LastQuery.SearchText).IsEqualTo("needle");
      await Assert.That(stub.LastQuery.SortDirection).IsEqualTo(AuditSortDirection.Ascending);
      await Assert.That(stub.LastQuery.Cursor).IsEqualTo(cursor);
      await Assert.That(stub.LastQuery.Offset).IsEqualTo(0);
      await Assert.That(stub.LastQuery.Limit).IsEqualTo(2);

      var noCursorQuery = new AuditQuery { Offset = 12, Limit = 1 };
      await PostgresAuditPaging.QueryPageAsync(stub, noCursorQuery);
      await Assert.That(stub.LastQuery!.Offset).IsEqualTo(12);

      using var cts = new CancellationTokenSource();
      await cts.CancelAsync();

      await Assert.That(async () => await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = 5 }, cts.Token))
         .Throws<OperationCanceledException>();
   }

   [Test]
   public async Task AddPostgresCopySinkWithConnectionStringAndRegisterAsReaderFalseOmitsReaderServices()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddPostgresCopySink("Host=127.0.0.1;Database=beskar_sink_only", registerAsReader: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      await Assert.That(provider.GetRequiredService<IAuditSink>()).IsTypeOf<PostgresCopyAuditSink>();
      await Assert.That(provider.GetRequiredService<PostgresCopyAuditSink>()).IsNotNull();
      await Assert.That(provider.GetService<PostgresAuditReader>()).IsNull();
      await Assert.That(provider.GetService<IAuditReader>()).IsNull();
      await Assert.That(provider.GetService<IAuditPurgeable>()).IsNull();
      await Assert.That(provider.GetService<IAuditCheckpointStore>()).IsNull();
   }

   [Test]
   public async Task AddPostgresCopySinkWithDiDataSourceAndRegisterAsReaderFalseOmitsReaderServices()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_di_only");

      var services = new ServiceCollection();
      services.AddSingleton(dataSource);
      services.AddBeskarAudit()
         .AddPostgresCopySink(o => o.EntriesTableName = "di_logs", registerAsReader: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var sink = provider.GetRequiredService<PostgresCopyAuditSink>();

      await Assert.That(sink.CopyCommand).Contains("\"di_logs\"");
      await Assert.That(ReferenceEquals(sink, provider.GetRequiredService<IAuditSink>())).IsTrue();
      await Assert.That(provider.GetService<PostgresAuditReader>()).IsNull();
      await Assert.That(provider.GetService<IAuditReader>()).IsNull();
   }

   [Test]
   public async Task MultipleConnectionStringRegistrationsIsolateKeyedDataSourcesPerSink()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddPostgresCopySink("Host=127.0.0.1;Database=beskar_db_alpha", o => o.EntriesTableName = "logs_alpha", registerAsReader: true)
         .AddPostgresCopySink("Host=127.0.0.1;Database=beskar_db_beta", o => o.EntriesTableName = "logs_beta", registerAsReader: false);

      var keyedDescriptors = services
         .Where(static d => d.IsKeyedService && d.ServiceType == typeof(NpgsqlDataSource))
         .ToArray();

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      await Assert.That(keyedDescriptors.Length).IsEqualTo(2);
      await Assert.That(ReferenceEquals(keyedDescriptors[0].ServiceKey, keyedDescriptors[1].ServiceKey)).IsFalse();

      var dsAlpha = provider.GetRequiredKeyedService<NpgsqlDataSource>(keyedDescriptors[0].ServiceKey!);
      var dsBeta = provider.GetRequiredKeyedService<NpgsqlDataSource>(keyedDescriptors[1].ServiceKey!);
      var defaultDs = provider.GetRequiredService<NpgsqlDataSource>();

      await Assert.That(ReferenceEquals(dsAlpha, dsBeta)).IsFalse();
      await Assert.That(ReferenceEquals(defaultDs, dsAlpha)).IsTrue();
      await Assert.That(dsAlpha.ConnectionString).Contains("beskar_db_alpha");
      await Assert.That(dsBeta.ConnectionString).Contains("beskar_db_beta");

      var sinks = provider.GetServices<IAuditSink>().OfType<PostgresCopyAuditSink>().ToArray();
      var concreteSink = provider.GetRequiredService<PostgresCopyAuditSink>();

      await Assert.That(sinks.Length).IsEqualTo(2);
      await Assert.That(sinks[0].CopyCommand).Contains("\"logs_alpha\"");
      await Assert.That(sinks[1].CopyCommand).Contains("\"logs_beta\"");
      await Assert.That(ReferenceEquals(concreteSink, sinks[1])).IsTrue();
   }

   [Test]
   public async Task ConcretePostgresCopyAuditSinkResolvesAcrossAllThreeOverloadsAndReaderInterfacesShareSingleton()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_all3");

      var diServices = new ServiceCollection();
      diServices.AddSingleton(dataSource);
      diServices.AddBeskarAudit().AddPostgresCopySink(o => o.EntriesTableName = "t_di");

      await using (var diProvider = diServices.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true }))
      {
         var concrete = diProvider.GetRequiredService<PostgresCopyAuditSink>();
         var reader = diProvider.GetRequiredService<PostgresAuditReader>();

         await Assert.That(concrete.CopyCommand).Contains("\"t_di\"");
         await Assert.That(ReferenceEquals(reader, diProvider.GetRequiredService<IAuditReader>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, diProvider.GetRequiredService<IAuditPurgeable>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, diProvider.GetRequiredService<IAuditCheckpointStore>())).IsTrue();
      }

      var connServices = new ServiceCollection();
      connServices.AddBeskarAudit().AddPostgresCopySink("Host=127.0.0.1;Database=beskar_conn", o => o.EntriesTableName = "t_conn");

      await using (var connProvider = connServices.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true }))
      {
         var concrete = connProvider.GetRequiredService<PostgresCopyAuditSink>();
         var reader = connProvider.GetRequiredService<PostgresAuditReader>();

         await Assert.That(concrete.CopyCommand).Contains("\"t_conn\"");
         await Assert.That(ReferenceEquals(reader, connProvider.GetRequiredService<IAuditReader>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, connProvider.GetRequiredService<IAuditPurgeable>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, connProvider.GetRequiredService<IAuditCheckpointStore>())).IsTrue();
      }

      var explicitServices = new ServiceCollection();
      explicitServices.AddBeskarAudit().AddPostgresCopySink(dataSource, o => o.EntriesTableName = "t_explicit");

      await using (var explicitProvider = explicitServices.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true }))
      {
         var concrete = explicitProvider.GetRequiredService<PostgresCopyAuditSink>();
         var reader = explicitProvider.GetRequiredService<PostgresAuditReader>();

         await Assert.That(concrete.CopyCommand).Contains("\"t_explicit\"");
         await Assert.That(ReferenceEquals(concrete, explicitProvider.GetRequiredService<IAuditSink>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, explicitProvider.GetRequiredService<IAuditReader>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, explicitProvider.GetRequiredService<IAuditPurgeable>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, explicitProvider.GetRequiredService<IAuditCheckpointStore>())).IsTrue();
      }
   }

   [Test]
   public async Task PostgresBuilderExtensionsGuardNullBuilderConnectionStringAndDataSourceArguments()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_guard");
      IAuditBuilder nullBuilder = null!;
      var services = new ServiceCollection();
      var builder = services.AddBeskarAudit();

      await Assert.That(() => nullBuilder.AddPostgresCopySink()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddPostgresCopySink("Host=127.0.0.1;Database=x")).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddPostgresCopySink(dataSource)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddPostgresReader()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddPostgresReader(dataSource)).Throws<ArgumentNullException>();

      await Assert.That(() => builder.AddPostgresCopySink((string)null!)).Throws<ArgumentException>();
      await Assert.That(() => builder.AddPostgresCopySink("")).Throws<ArgumentException>();
      await Assert.That(() => builder.AddPostgresCopySink((NpgsqlDataSource)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddPostgresReader((NpgsqlDataSource)null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AddPostgresCopySinkWithExplicitDataSourceReplacesConcreteSinkOnSubsequentCall()
   {
      await using var ds1 = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_e1");
      await using var ds2 = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_e2");

      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddPostgresCopySink(ds1, o => o.EntriesTableName = "logs_one", registerAsReader: false)
         .AddPostgresCopySink(ds2, o => o.EntriesTableName = "logs_two", registerAsReader: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var sinks = provider.GetServices<IAuditSink>().OfType<PostgresCopyAuditSink>().ToArray();
      var concrete = provider.GetRequiredService<PostgresCopyAuditSink>();

      await Assert.That(sinks.Length).IsEqualTo(2);
      await Assert.That(concrete.CopyCommand).Contains("\"logs_two\"");
      await Assert.That(ReferenceEquals(concrete, sinks[1])).IsTrue();
   }

   [Test]
   public async Task MixingExplicitDataSourceAndConnectionStringCopySinkOverloadsResolvesLastConcreteSink()
   {
      await using var explicitDataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_mix_explicit");

      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddPostgresCopySink(explicitDataSource, o => o.EntriesTableName = "logs_explicit", registerAsReader: false)
         .AddPostgresCopySink("Host=127.0.0.1;Database=beskar_mix_conn", o => o.EntriesTableName = "logs_conn", registerAsReader: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var sinks = provider.GetServices<IAuditSink>().OfType<PostgresCopyAuditSink>().ToArray();
      var concrete = provider.GetRequiredService<PostgresCopyAuditSink>();

      await Assert.That(sinks.Length).IsEqualTo(2);
      await Assert.That(ReferenceEquals(concrete, sinks[^1])).IsTrue();
      await Assert.That(concrete.CopyCommand).Contains("\"logs_conn\"");
   }

   [Test]
   public async Task AuditReaderVerifyRangeFromCheckpointRejectsInvalidEcdsaStartCheckpointOffline()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Database=beskar_offline");
      var hasher = Sha256AuditHasher.Instance;
      var reader = new PostgresAuditReader(dataSource, hasher: hasher);
      var scope = new AuditScopeKey("guild", "g-ec");

      using var signerA = new EcdsaAuditCheckpointSigner("es256-a");
      using var signerB = new EcdsaAuditCheckpointSigner("es256-a");

      var cp = PostgresChainVerificationHelper.CreateCheckpoint(
         scope,
         AuditSequenceNumber.First,
         AuditHash.Parse(new string('f', 64), CultureInfo.InvariantCulture),
         signerA,
         hasher,
         BaseUtc);

      var result = await reader.VerifyRangeFromCheckpointAsync(cp, signerB);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);
      await Assert.That(result.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(result.HeadHash).IsEqualTo(AuditHash.Empty);
   }

   [Test]
   public async Task PagingWithExactSingleRecordSetsHasMoreFalseAndNullCursor()
   {
      var r1 = CreateRecord(BaseUtc, "only.one");
      var stub = new StubAuditReader([r1]);

      var page = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = 1 });

      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(page.Items[0].Id).IsEqualTo(r1.Id);
      await Assert.That(page.HasMore).IsFalse();
      await Assert.That(page.NextCursor).IsNull();
      await Assert.That(stub.LastQuery!.Limit).IsEqualTo(2);
   }

   [Test]
   public async Task AddPostgresReaderWithDiDataSourceAndExplicitDataSourcePassValidateScopesAndBuild()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_reader_di");

      var diServices = new ServiceCollection();
      diServices.AddSingleton(dataSource);
      diServices.AddSingleton<TimeProvider>(TimeProvider.System);
      diServices.AddBeskarAudit().AddPostgresReader(o => o.UseSnakeCaseColumnNames = true);

      await using (var provider = diServices.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true }))
      {
         var reader = provider.GetRequiredService<PostgresAuditReader>();

         await Assert.That(ReferenceEquals(reader, provider.GetRequiredService<IAuditReader>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, provider.GetRequiredService<IAuditPurgeable>())).IsTrue();
         await Assert.That(ReferenceEquals(reader, provider.GetRequiredService<IAuditCheckpointStore>())).IsTrue();
      }

      var explicitServices = new ServiceCollection();
      explicitServices.AddBeskarAudit().AddPostgresReader(dataSource, o => o.Schema = "audit");

      await using (var provider = explicitServices.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true }))
      {
         var reader = provider.GetRequiredService<PostgresAuditReader>();

         await Assert.That(ReferenceEquals(reader, provider.GetRequiredService<IAuditReader>())).IsTrue();
      }
   }

   private static AuditRecord CreateRecord(DateTimeOffset occurredAtUtc, string eventCode)
      => new()
      {
         Id = AuditRecordId.NewId(occurredAtUtc),
         OccurredAtUtc = occurredAtUtc,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "g-1",
         PayloadJson = "{}"
      };
}
