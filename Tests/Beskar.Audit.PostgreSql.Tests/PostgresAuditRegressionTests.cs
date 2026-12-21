using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.PostgreSql.DependencyInjection;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Beskar.Audit.PostgreSql.Tests.Helpers;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests;

public sealed class PostgresAuditRegressionTests
{
   [Test]
   public async Task IdentifierFormatterRejectsEmbeddedNullCharacters()
   {
      await Assert.That(() => PostgresIdentifierFormatter.QuoteIdentifier("bad\0id".AsSpan())).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.QualifyTable("tbl\0name", "public")).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.QualifyTable("AuditLogs", "bad\0schema")).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.FormatColumn("Col\0Name", useSnakeCase: true)).Throws<ArgumentException>();
   }

   [Test]
   public async Task PostgresChainVerificationFailsClosedOnUndefinedSeverity()
   {
      var scope = new AuditScopeKey("tenant", "t-pg-sev");
      var occurred = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var raw = new AuditRecord
      {
         Id = AuditRecordId.NewId(occurred),
         OccurredAtUtc = occurred,
         EventCode = "pg.sev.tamper",
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-pg-sev",
         PayloadJson = "{}"
      };

      var hash = DefaultAuditHasher.Instance.ComputeRecordHash(raw, AuditSequenceNumber.First, AuditHash.Genesis);
      var stamped = raw.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, hash);

      var verification = await PostgresChainVerificationHelper.VerifyCheckedRangeAsync(
         scope,
         ToAsyncEnumerable(new PostgresVerifiedRecord(stamped, HasInvalidSeverity: true)),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint: null,
         checkpointVerifier: null,
         DefaultAuditHasher.Instance);

      await Assert.That(verification.IsValid).IsFalse();
      await Assert.That(verification.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
   }

   [Test]
   public async Task PopulateUndefinedSeverityPurgeCommandEmitsNotAnyDefinedSeveritiesWithOverridesAndLegalHolds()
   {
      var layout = new PostgresAuditTableLayout();
      var allSeverities = AuditSeverity.GetAllValues();
      var defined = new short[allSeverities.Length];

      for (var i = 0; i < allSeverities.Length; i++)
      {
         defined[i] = (short)allSeverities[i];
      }

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateUndefinedSeverityPurgeCommand(
         command,
         layout,
         defined,
         cutoffTicks: 999999L,
         ["Billing"],
         [new AuditScopeKey("tenant", "t-hold")]);

      await Assert.That(command.CommandText).Contains("DELETE FROM \"AuditLogs\" WHERE NOT (\"Severity\" = ANY(@p_defined_sevs)) AND \"OccurredAtUtcTicks\" < @p_cutoff");
      await Assert.That(command.CommandText).Contains("AND NOT (LOWER(\"Category\") = ANY(@p_excluded_cats))");
      await Assert.That(command.CommandText).Contains("AND (\"ScopeType\" IS DISTINCT FROM @p_hold_st_0 OR \"ScopeId\" IS DISTINCT FROM @p_hold_si_0)");
      await Assert.That((short[])command.Parameters["p_defined_sevs"].Value!).IsEquivalentTo(defined);
   }

   [Test]
   public async Task AddPostgresCopySinkCoexistsWithScopedAuditSinkUnderValidateScopes()
   {
      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Port=5432;Database=audit_test;Username=postgres;Password=postgres");

      var services = new ServiceCollection();
      services.AddSingleton(dataSource);
      services.AddScoped<IAuditSink, ScopedDummyPostgresAuditSink>();

      services.AddBeskarAudit()
         .AddPostgresCopySink(o => o.EntriesTableName = "LogsA", registerAsReader: false)
         .AddPostgresCopySink("Host=127.0.0.1;Port=5432;Database=audit_b;Username=postgres;Password=postgres", o => o.EntriesTableName = "LogsB", registerAsReader: false)
         .AddPostgresCopySink(dataSource, o => o.EntriesTableName = "LogsC", registerAsReader: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var concreteSink = provider.GetRequiredService<PostgresCopyAuditSink>();

      await Assert.That(concreteSink).IsNotNull();
   }

   private static async IAsyncEnumerable<PostgresVerifiedRecord> ToAsyncEnumerable(params PostgresVerifiedRecord[] items)
   {
      for (var i = 0; i < items.Length; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
