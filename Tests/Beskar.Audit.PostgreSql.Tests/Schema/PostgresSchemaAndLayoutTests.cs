using System.Globalization;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests.Schema;

public sealed class PostgresSchemaAndLayoutTests
{
   [Test]
   public async Task IdentifierFormatterQuotesEscapesQualifiesAndConvertsSnakeCase()
   {
      await Assert.That(PostgresIdentifierFormatter.QuoteIdentifier("AuditLogs".AsSpan())).IsEqualTo("\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QuoteIdentifier("bad\"name".AsSpan())).IsEqualTo("\"bad\"\"name\"");
      await Assert.That(() => PostgresIdentifierFormatter.QuoteIdentifier("   ".AsSpan())).Throws<ArgumentException>();

      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", null)).IsEqualTo("\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", "audit")).IsEqualTo("\"audit\".\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QualifyTable("t\"1", "s\"1")).IsEqualTo("\"s\"\"1\".\"t\"\"1\"");
      await Assert.That(() => PostgresIdentifierFormatter.QualifyTable(" ", "public")).Throws<ArgumentException>();

      await Assert.That(PostgresIdentifierFormatter.FormatColumn("OccurredAtUtcTicks", useSnakeCase: false)).IsEqualTo("\"OccurredAtUtcTicks\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("OccurredAtUtcTicks", useSnakeCase: true)).IsEqualTo("\"occurred_at_utc_ticks\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("Col\"Name", useSnakeCase: true)).IsEqualTo("\"col\"\"_name\"");
      await Assert.That(() => PostgresIdentifierFormatter.FormatColumn("", useSnakeCase: true)).Throws<ArgumentException>();
   }

   [Test]
   public async Task TableLayoutBuildsPascalAndSnakeCaseColumnsAndBinaryCopyCommand()
   {
      var pascalLayout = new PostgresAuditTableLayout();

      await Assert.That(pascalLayout.QualifiedEntriesTable).IsEqualTo("\"AuditLogs\"");
      await Assert.That(pascalLayout.QualifiedCheckpointsTable).IsEqualTo("\"AuditCheckpoints\"");
      await Assert.That(pascalLayout.EntryColumnList.Split(", ").Length).IsEqualTo(22);
      await Assert.That(pascalLayout.CheckpointColumnList.Split(", ").Length).IsEqualTo(9);
      await Assert.That(pascalLayout.EntryCopyCommand).StartsWith("COPY \"AuditLogs\" (\"Id\", \"OccurredAtUtcTicks\",");
      await Assert.That(pascalLayout.EntryCopyCommand).EndsWith("FROM STDIN (FORMAT BINARY)");

      var snakeLayout = new PostgresAuditTableLayout(new PostgresAuditSchemaOptions
      {
         Schema = "sec",
         EntriesTableName = "audit_logs",
         CheckpointsTableName = "audit_checkpoints",
         UseSnakeCaseColumnNames = true
      });

      await Assert.That(snakeLayout.QualifiedEntriesTable).IsEqualTo("\"sec\".\"audit_logs\"");
      await Assert.That(snakeLayout.QualifiedCheckpointsTable).IsEqualTo("\"sec\".\"audit_checkpoints\"");
      await Assert.That(snakeLayout.OccurredAtUtcTicks).IsEqualTo("\"occurred_at_utc_ticks\"");
      await Assert.That(snakeLayout.ScopeSequence).IsEqualTo("\"scope_sequence\"");
      await Assert.That(snakeLayout.SubjectId).IsEqualTo("\"subject_id\"");
      await Assert.That(snakeLayout.EntryCopyCommand).StartsWith("COPY \"sec\".\"audit_logs\" (\"id\", \"occurred_at_utc_ticks\",");
   }

   [Test]
   public async Task SchemaSqlGeneratesTablesPartitionsIndexProfilesAndHandlesLeapAndYearRollover()
   {
      var minimalSql = PostgresAuditSchemaSql.BuildEntriesTableSql(new PostgresAuditSchemaOptions
      {
         IndexProfile = PostgresAuditIndexProfile.Minimal
      });

      var highSql = PostgresAuditSchemaSql.BuildEntriesTableSql(new PostgresAuditSchemaOptions
      {
         IndexProfile = PostgresAuditIndexProfile.HighThroughput
      });

      var fullSql = PostgresAuditSchemaSql.BuildEntriesTableSql(new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         IndexProfile = PostgresAuditIndexProfile.Full,
         UseSnakeCaseColumnNames = true
      });

      await Assert.That(minimalSql).Contains("PRIMARY KEY (\"Id\")");
      await Assert.That(minimalSql).Contains("IX_AuditLogs_Scope_Time");
      await Assert.That(minimalSql).DoesNotContain("IX_AuditLogs_Scope_Seq");

      await Assert.That(highSql).Contains("IX_AuditLogs_Scope_Seq");
      await Assert.That(highSql).DoesNotContain("IX_AuditLogs_Actor_Time");

      await Assert.That(fullSql).Contains("\"audit\".\"AuditLogs\"");
      await Assert.That(fullSql).Contains("\"occurred_at_utc_ticks\" bigint NOT NULL");
      await Assert.That(fullSql).Contains("IX_AuditLogs_Actor_Time");
      await Assert.That(fullSql).Contains("IX_AuditLogs_Target_Time");
      await Assert.That(fullSql).Contains("IX_AuditLogs_Operation_Time");
      await Assert.That(fullSql).Contains("IX_AuditLogs_EventCode_Time");
      await Assert.That(fullSql).Contains("IX_AuditLogs_Severity_Time");
      await Assert.That(fullSql).Contains("IX_AuditLogs_Time");

      var partitionedSql = PostgresAuditSchemaSql.BuildPartitionedParentTableSql(new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "AuditLogs"
      });

      await Assert.That(partitionedSql).Contains("PRIMARY KEY (\"OccurredAtUtcTicks\", \"Id\")");
      await Assert.That(partitionedSql).Contains("PARTITION BY RANGE (\"OccurredAtUtcTicks\")");

      var checkpointsSql = PostgresAuditSchemaSql.BuildCheckpointsTableSql(new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         CheckpointsTableName = "AuditCheckpoints"
      });

      await Assert.That(checkpointsSql).Contains("CREATE TABLE IF NOT EXISTS \"audit\".\"AuditCheckpoints\"");
      await Assert.That(checkpointsSql).Contains("IX_AuditCheckpoints_Scope_Seq");

      await Assert.That(PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 2024, 2)).IsEqualTo("AuditLogs_2024_02");
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName(" ", 2024, 2)).Throws<ArgumentException>();

      var leapStart = new DateTimeOffset(2024, 2, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
      var leapEnd = new DateTimeOffset(2024, 3, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
      var leapSql = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2024, 2, "AuditLogs", "audit");

      await Assert.That(leapSql).Contains("\"audit\".\"AuditLogs_2024_02\" PARTITION OF \"audit\".\"AuditLogs\"");
      await Assert.That(leapSql).Contains($"FROM ({leapStart.ToString(CultureInfo.InvariantCulture)}) TO ({leapEnd.ToString(CultureInfo.InvariantCulture)})");

      var decStart = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
      var janNext = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
      var rolloverSql = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2026, 12);

      await Assert.That(rolloverSql).Contains($"FROM ({decStart.ToString(CultureInfo.InvariantCulture)}) TO ({janNext.ToString(CultureInfo.InvariantCulture)})");

      var dropSql = PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(2026, 12, "AuditLogs", "audit");
      await Assert.That(dropSql).IsEqualTo("DROP TABLE IF EXISTS \"audit\".\"AuditLogs_2026_12\";");

      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_test");
      await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(dataSource, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), monthsCount: 0);
   }
}
