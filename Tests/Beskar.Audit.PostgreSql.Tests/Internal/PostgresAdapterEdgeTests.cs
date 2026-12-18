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

namespace Beskar.Audit.PostgreSql.Tests.Internal;

public sealed class PostgresAdapterEdgeTests
{
   [Test]
   public async Task LegalHoldExclusionSqlUsesNullSafeComparisonSoGlobalRowsCanStillBePurged()
   {
      var layout = new PostgresAuditTableLayout();
      AuditScopeKey[] holds = [new AuditScopeKey("guild", "g-held")];

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(command, layout, "billing", cutoffTicks: 1000L, holds);

      await Assert.That(command.CommandText).Contains("IS DISTINCT FROM");
   }

   [Test]
   public async Task PurgeCommandsMatchCategoryRetentionCaseInsensitively()
   {
      var layout = new PostgresAuditTableLayout();

      using var categoryCommand = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(categoryCommand, layout, "Billing", cutoffTicks: 1000L, []);

      using var severityCommand = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(
         severityCommand,
         layout,
         AuditSeverity.Trace,
         cutoffTicks: 1000L,
         ["Billing"],
         []);

      await Assert.That(categoryCommand.CommandText).Contains("LOWER(");
      await Assert.That(severityCommand.CommandText).Contains("LOWER(");
   }

   [Test]
   public async Task SearchTextFilterUsesCaseInsensitiveMatching()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { SearchText = "Raid" });

      await Assert.That(command.CommandText).Contains("LOWER(");
   }

   [Test]
   public async Task ChainVerificationHelperRejectsZeroedSequenceAndCrossScopeEndCheckpoint()
   {
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("pg-secret-key-32-bytes-long-test", "k-pg");

      var d1 = new AuditRecord
      {
         Id = AuditRecordId.NewId(t0),
         OccurredAtUtc = t0,
         EventCode = "ev.1",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "pg-1",
         PayloadJson = "{}"
      };

      var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
      var zeroed = d1.WithChainStamp(AuditSequenceNumber.Genesis, AuditHash.Genesis, h1);

      var zeroResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([zeroed]),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         hasher);

      await Assert.That(zeroResult.IsValid).IsFalse();
      await Assert.That(zeroResult.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);

      var cpOtherScope = PostgresChainVerificationHelper.CreateCheckpoint(
         new AuditScopeKey("guild", "pg-other"),
         AuditSequenceNumber.First,
         h1,
         signer,
         hasher,
         t0);

      var d2 = new AuditRecord
      {
         Id = AuditRecordId.NewId(t0.AddSeconds(1)),
         OccurredAtUtc = t0.AddSeconds(1),
         EventCode = "ev.2",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "pg-1",
         PayloadJson = "{}"
      };

      var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
      var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

      var crossScopeResult = await PostgresChainVerificationHelper.VerifyRangeAsync(
         ToAsync([r2]),
         new AuditSequenceNumber(2),
         h1,
         expectedCheckpoint: cpOtherScope,
         checkpointVerifier: signer,
         hasher);

      await Assert.That(crossScopeResult.IsValid).IsFalse();
   }

   [Test]
   public async Task PostgresAuditPagingHandlesIntMaxValueLimitWithoutOverflow()
   {
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var r1 = new AuditRecord
      {
         Id = AuditRecordId.NewId(t0),
         OccurredAtUtc = t0,
         EventCode = "pg.1",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info
      };

      var stub = new StubAuditReader([r1]);
      var page = await PostgresAuditPaging.QueryPageAsync(stub, new AuditQuery { Limit = int.MaxValue });

      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(stub.LastQuery!.Limit).IsGreaterThan(0);
   }

   [Test]
   public async Task BuildDropMonthlyPartitionSqlRejectsOutOfRangeMonth()
   {
      await Assert.That(() => PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(2026, 13))
         .Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task MultipleAddPostgresCopySinkRegistrationsPreserveBothTableSinks()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_test");

      var services = new ServiceCollection();
      services.AddSingleton(dataSource);
      services.AddBeskarAudit()
         .AddPostgresCopySink(o => o.EntriesTableName = "audit_logs_a")
         .AddPostgresCopySink(o => o.EntriesTableName = "audit_logs_b");

      await using var provider = services.BuildServiceProvider();
      var sinks = provider.GetServices<IAuditSink>().OfType<PostgresCopyAuditSink>().ToArray();

      await Assert.That(sinks.Length).IsEqualTo(2);
      await Assert.That(sinks.Any(static s => s.CopyCommand.Contains("audit_logs_a", StringComparison.Ordinal))).IsTrue();
      await Assert.That(sinks.Any(static s => s.CopyCommand.Contains("audit_logs_b", StringComparison.Ordinal))).IsTrue();
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
