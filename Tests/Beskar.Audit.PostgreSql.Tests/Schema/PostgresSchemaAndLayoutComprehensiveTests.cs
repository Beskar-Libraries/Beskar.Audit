using System.Globalization;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests.Schema;

public sealed class PostgresSchemaAndLayoutComprehensiveTests
{
   private static readonly string[] ExpectedPascalEntryColumns =
   [
      "\"Id\"", "\"OccurredAtUtcTicks\"", "\"ScopeSequence\"", "\"EventCode\"", "\"EventVersion\"",
      "\"Category\"", "\"Severity\"", "\"ScopeType\"", "\"ScopeId\"", "\"ActorId\"", "\"TargetId\"",
      "\"SubjectId\"", "\"Message\"", "\"PayloadJson\"", "\"ExtraJson\"", "\"TraceId\"",
      "\"CorrelationId\"", "\"OperationId\"", "\"ClientIp\"", "\"UserAgent\"", "\"PreviousHash\"", "\"Hash\""
   ];

   private static readonly string[] ExpectedSnakeEntryColumns =
   [
      "\"id\"", "\"occurred_at_utc_ticks\"", "\"scope_sequence\"", "\"event_code\"", "\"event_version\"",
      "\"category\"", "\"severity\"", "\"scope_type\"", "\"scope_id\"", "\"actor_id\"", "\"target_id\"",
      "\"subject_id\"", "\"message\"", "\"payload_json\"", "\"extra_json\"", "\"trace_id\"",
      "\"correlation_id\"", "\"operation_id\"", "\"client_ip\"", "\"user_agent\"", "\"previous_hash\"", "\"hash\""
   ];

   private static readonly string[] ExpectedPascalCheckpointColumns =
   [
      "\"Id\"", "\"ScopeType\"", "\"ScopeId\"", "\"UpToSequence\"", "\"HeadHash\"",
      "\"SignedAtUtcTicks\"", "\"KeyId\"", "\"Algorithm\"", "\"SignatureBase64\""
   ];

   private static readonly string[] ExpectedSnakeCheckpointColumns =
   [
      "\"id\"", "\"scope_type\"", "\"scope_id\"", "\"up_to_sequence\"", "\"head_hash\"",
      "\"signed_at_utc_ticks\"", "\"key_id\"", "\"algorithm\"", "\"signature_base64\""
   ];

   [Test]
   public async Task EntryCopyCommandBuildEntriesTableSqlAndLayoutAlignAll22ColumnsInPascalCase()
   {
      var options = new PostgresAuditSchemaOptions { UseSnakeCaseColumnNames = false };
      var layout = new PostgresAuditTableLayout(options);
      var tableSql = PostgresAuditSchemaSql.BuildEntriesTableSql(options);

      var layoutColumns = layout.EntryColumnList.Split(", ");
      var copyColumns = ExtractCopyColumns(layout.EntryCopyCommand);
      var ddlColumns = ExtractTableDefinitionColumns(tableSql);

      await Assert.That(layoutColumns).IsEquivalentTo(ExpectedPascalEntryColumns);
      await Assert.That(copyColumns).IsEquivalentTo(ExpectedPascalEntryColumns);
      await Assert.That(ddlColumns).IsEquivalentTo(ExpectedPascalEntryColumns);
   }

   [Test]
   public async Task EntryCopyCommandBuildEntriesTableSqlAndLayoutAlignAll22ColumnsInSnakeCase()
   {
      var options = new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "audit_logs",
         UseSnakeCaseColumnNames = true
      };

      var layout = new PostgresAuditTableLayout(options);
      var tableSql = PostgresAuditSchemaSql.BuildEntriesTableSql(options);

      var layoutColumns = layout.EntryColumnList.Split(", ");
      var copyColumns = ExtractCopyColumns(layout.EntryCopyCommand);
      var ddlColumns = ExtractTableDefinitionColumns(tableSql);

      await Assert.That(layoutColumns).IsEquivalentTo(ExpectedSnakeEntryColumns);
      await Assert.That(copyColumns).IsEquivalentTo(ExpectedSnakeEntryColumns);
      await Assert.That(ddlColumns).IsEquivalentTo(ExpectedSnakeEntryColumns);
   }

   [Test]
   public async Task BuildCheckpointsTableSqlAndLayoutAlignAll9ColumnsInPascalCaseAndSnakeCase()
   {
      var pascalOptions = new PostgresAuditSchemaOptions { UseSnakeCaseColumnNames = false };
      var pascalLayout = new PostgresAuditTableLayout(pascalOptions);
      var pascalDdl = PostgresAuditSchemaSql.BuildCheckpointsTableSql(pascalOptions);

      var snakeOptions = new PostgresAuditSchemaOptions { UseSnakeCaseColumnNames = true };
      var snakeLayout = new PostgresAuditTableLayout(snakeOptions);
      var snakeDdl = PostgresAuditSchemaSql.BuildCheckpointsTableSql(snakeOptions);

      await Assert.That(pascalLayout.CheckpointColumnList.Split(", ")).IsEquivalentTo(ExpectedPascalCheckpointColumns);
      await Assert.That(ExtractTableDefinitionColumns(pascalDdl)).IsEquivalentTo(ExpectedPascalCheckpointColumns);

      await Assert.That(snakeLayout.CheckpointColumnList.Split(", ")).IsEquivalentTo(ExpectedSnakeCheckpointColumns);
      await Assert.That(ExtractTableDefinitionColumns(snakeDdl)).IsEquivalentTo(ExpectedSnakeCheckpointColumns);
   }

   [Test]
   public async Task BuildCheckpointsTableSqlWithSnakeCaseEmitsAllSnakeCaseColumnsAndIndex()
   {
      var sql = PostgresAuditSchemaSql.BuildCheckpointsTableSql(new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         CheckpointsTableName = "audit_checkpoints",
         UseSnakeCaseColumnNames = true
      });

      await Assert.That(sql).Contains("CREATE TABLE IF NOT EXISTS \"audit\".\"audit_checkpoints\"");
      await Assert.That(sql).Contains("\"up_to_sequence\" bigint NOT NULL");
      await Assert.That(sql).Contains("\"head_hash\" varchar(64) NOT NULL");
      await Assert.That(sql).Contains("\"signed_at_utc_ticks\" bigint NOT NULL");
      await Assert.That(sql).Contains("\"signature_base64\" varchar(512) NOT NULL");
      await Assert.That(sql).Contains(
         "CREATE INDEX IF NOT EXISTS \"IX_audit_checkpoints_Scope_Seq\" ON \"audit\".\"audit_checkpoints\" (\"scope_type\", \"scope_id\", \"up_to_sequence\");");
   }

   [Test]
   public async Task BuildEntriesAndPartitionedTableSqlEscapeAdversarialSchemaTableAndIndexNames()
   {
      var options = new PostgresAuditSchemaOptions
      {
         Schema = "audit\"; DROP SCHEMA x; --",
         EntriesTableName = "logs\"; DROP TABLE y; --",
         IndexProfile = PostgresAuditIndexProfile.Full
      };

      var entriesSql = PostgresAuditSchemaSql.BuildEntriesTableSql(options);
      var partitionedSql = PostgresAuditSchemaSql.BuildPartitionedParentTableSql(options);

      const string escapedQualified = "\"audit\"\"; DROP SCHEMA x; --\".\"logs\"\"; DROP TABLE y; --\"";
      const string escapedScopeIndex = "\"IX_logs\"\"; DROP TABLE y; --_Scope_Time\"";
      const string escapedSeqIndex = "\"IX_logs\"\"; DROP TABLE y; --_Scope_Seq\"";
      const string escapedActorIndex = "\"IX_logs\"\"; DROP TABLE y; --_Actor_Time\"";

      await Assert.That(entriesSql).Contains($"CREATE TABLE IF NOT EXISTS {escapedQualified}");
      await Assert.That(entriesSql).Contains($"CREATE INDEX IF NOT EXISTS {escapedScopeIndex} ON {escapedQualified}");
      await Assert.That(entriesSql).Contains($"CREATE INDEX IF NOT EXISTS {escapedSeqIndex} ON {escapedQualified}");
      await Assert.That(entriesSql).Contains($"CREATE INDEX IF NOT EXISTS {escapedActorIndex} ON {escapedQualified}");

      await Assert.That(partitionedSql).Contains($"CREATE TABLE IF NOT EXISTS {escapedQualified}");
      await Assert.That(partitionedSql).Contains($"CREATE INDEX IF NOT EXISTS {escapedScopeIndex} ON {escapedQualified}");
      await Assert.That(partitionedSql).Contains("PARTITION BY RANGE (\"OccurredAtUtcTicks\");");
   }

   [Test]
   public async Task BuildCheckpointsAndMonthlyPartitionSqlEscapeAdversarialSchemaAndTableNames()
   {
      const string schema = "s\"1";
      const string table = "t\"1";

      var cpSql = PostgresAuditSchemaSql.BuildCheckpointsTableSql(new PostgresAuditSchemaOptions
      {
         Schema = schema,
         CheckpointsTableName = table
      });

      var createPartSql = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2026, 6, table, schema);
      var dropPartSql = PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(2026, 6, table, schema);

      await Assert.That(cpSql).Contains("CREATE TABLE IF NOT EXISTS \"s\"\"1\".\"t\"\"1\"");
      await Assert.That(cpSql).Contains("CREATE INDEX IF NOT EXISTS \"IX_t\"\"1_Scope_Seq\" ON \"s\"\"1\".\"t\"\"1\"");
      await Assert.That(createPartSql).Contains("CREATE TABLE IF NOT EXISTS \"s\"\"1\".\"t\"\"1_2026_06\" PARTITION OF \"s\"\"1\".\"t\"\"1\"");
      await Assert.That(dropPartSql).IsEqualTo("DROP TABLE IF EXISTS \"s\"\"1\".\"t\"\"1_2026_06\";");
   }

   [Test]
   public async Task GetMonthlyPartitionNameValidatesMinMaxAndOutOfRangeYearMonthAndTableName()
   {
      await Assert.That(PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 1, 1)).IsEqualTo("AuditLogs_0001_01");
      await Assert.That(PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 9999, 12)).IsEqualTo("AuditLogs_9999_12");

      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 0, 1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", -1, 1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 10000, 1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 2026, 0)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("AuditLogs", 2026, 13)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName(null!, 2026, 1)).Throws<ArgumentException>();
      await Assert.That(() => PostgresAuditSchemaSql.GetMonthlyPartitionName("", 2026, 1)).Throws<ArgumentException>();
   }

   [Test]
   public async Task BuildCreateMonthlyPartitionSqlRejectsOutOfRangeDates()
   {
      await Assert.That(() => PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(0, 1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(10000, 1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2026, 0)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2026, 13)).Throws<ArgumentOutOfRangeException>();

      var nov9999 = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(9999, 11);
      var expectedStart = new DateTimeOffset(9999, 11, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
      var expectedEnd = new DateTimeOffset(9999, 12, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;

      await Assert.That(nov9999).Contains($"FROM ({expectedStart.ToString(CultureInfo.InvariantCulture)}) TO ({expectedEnd.ToString(CultureInfo.InvariantCulture)})");
   }

   [Test]
   public async Task BuildCreateMonthlyPartitionSqlHandlesMaxYearDecemberWithoutOverflow()
   {
      var dec9999 = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(9999, 12);
      var expectedStart = new DateTimeOffset(9999, 12, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;

      await Assert.That(dec9999).Contains("CREATE TABLE IF NOT EXISTS");
      await Assert.That(dec9999).Contains("\"AuditLogs_9999_12\"");
      await Assert.That(dec9999).Contains($"FROM ({expectedStart.ToString(CultureInfo.InvariantCulture)})");
   }

   [Test]
   public async Task BuildDropMonthlyPartitionSqlHandlesMinMaxDatesAndRejectsInvalidBounds()
   {
      await Assert.That(PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(1, 1)).IsEqualTo("DROP TABLE IF EXISTS \"AuditLogs_0001_01\";");
      await Assert.That(PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(9999, 12)).IsEqualTo("DROP TABLE IF EXISTS \"AuditLogs_9999_12\";");
      await Assert.That(() => PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(0, 6)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(10000, 6)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(2026, 0)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task EnsureSchemaAndEnsureMonthlyPartitionsGuardNullDataSourceAndNegativeMonths()
   {
      await Assert.That(async () => await PostgresAuditSchemaSql.EnsureSchemaAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(
         null!,
         new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
         3)).Throws<ArgumentNullException>();

      await using var dataSource = NpgsqlDataSource.Create("Host=127.0.0.1;Database=beskar_test");
      await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(
         dataSource,
         new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
         monthsCount: -3);
   }

   [Test]
   public async Task IdentifierFormatterHandlesAcronymsDigitsConsecutiveCapitalsAndWhitespaceEdgeCases()
   {
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("ClientIp", useSnakeCase: true)).IsEqualTo("\"client_ip\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("SignatureBase64", useSnakeCase: true)).IsEqualTo("\"signature_base64\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("UserID", useSnakeCase: true)).IsEqualTo("\"user_i_d\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("HTTP2Code", useSnakeCase: true)).IsEqualTo("\"h_t_t_p2_code\"");
      await Assert.That(PostgresIdentifierFormatter.FormatColumn("id", useSnakeCase: true)).IsEqualTo("\"id\"");

      await Assert.That(PostgresIdentifierFormatter.QuoteIdentifier("  Padded  ".AsSpan())).IsEqualTo("\"  Padded  \"");
      await Assert.That(() => PostgresIdentifierFormatter.QuoteIdentifier(ReadOnlySpan<char>.Empty)).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.QuoteIdentifier("\t\r\n".AsSpan())).Throws<ArgumentException>();

      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", null)).IsEqualTo("\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", "")).IsEqualTo("\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", "   ")).IsEqualTo("\"AuditLogs\"");
      await Assert.That(PostgresIdentifierFormatter.QualifyTable("AuditLogs", "public")).IsEqualTo("\"public\".\"AuditLogs\"");

      await Assert.That(() => PostgresIdentifierFormatter.QualifyTable(null!, "public")).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.FormatColumn(null!, useSnakeCase: false)).Throws<ArgumentException>();
      await Assert.That(() => PostgresIdentifierFormatter.FormatColumn("   ", useSnakeCase: true)).Throws<ArgumentException>();
   }

   [Test]
   public async Task PartitionedParentTableSqlWithSnakeCaseUsesSnakeCasePartitionKeyAndPrimaryKey()
   {
      var sql = PostgresAuditSchemaSql.BuildPartitionedParentTableSql(new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "audit_logs",
         UseSnakeCaseColumnNames = true,
         IndexProfile = PostgresAuditIndexProfile.Minimal
      });

      await Assert.That(sql).Contains("PRIMARY KEY (\"occurred_at_utc_ticks\", \"id\")");
      await Assert.That(sql).Contains(") PARTITION BY RANGE (\"occurred_at_utc_ticks\");");
      await Assert.That(sql).Contains("\"IX_audit_logs_Scope_Time\" ON \"audit\".\"audit_logs\" (\"scope_type\", \"scope_id\", \"occurred_at_utc_ticks\")");
      await Assert.That(sql).DoesNotContain("IX_audit_logs_Scope_Seq");
   }

   [Test]
   public async Task TableLayoutIndividualColumnPropertiesMatchAll28PascalAndSnakeCaseNames()
   {
      var pascal = new PostgresAuditTableLayout(new PostgresAuditSchemaOptions { UseSnakeCaseColumnNames = false });
      var snake = new PostgresAuditTableLayout(new PostgresAuditSchemaOptions { UseSnakeCaseColumnNames = true });

      string[] pascalProps =
      [
         pascal.Id, pascal.OccurredAtUtcTicks, pascal.ScopeSequence, pascal.EventCode, pascal.EventVersion,
         pascal.Category, pascal.Severity, pascal.ScopeType, pascal.ScopeId, pascal.ActorId, pascal.TargetId,
         pascal.SubjectId, pascal.Message, pascal.PayloadJson, pascal.ExtraJson, pascal.TraceId,
         pascal.CorrelationId, pascal.OperationId, pascal.ClientIp, pascal.UserAgent, pascal.PreviousHash, pascal.Hash,
         pascal.UpToSequence, pascal.HeadHash, pascal.SignedAtUtcTicks, pascal.KeyId, pascal.Algorithm, pascal.SignatureBase64
      ];

      string[] snakeProps =
      [
         snake.Id, snake.OccurredAtUtcTicks, snake.ScopeSequence, snake.EventCode, snake.EventVersion,
         snake.Category, snake.Severity, snake.ScopeType, snake.ScopeId, snake.ActorId, snake.TargetId,
         snake.SubjectId, snake.Message, snake.PayloadJson, snake.ExtraJson, snake.TraceId,
         snake.CorrelationId, snake.OperationId, snake.ClientIp, snake.UserAgent, snake.PreviousHash, snake.Hash,
         snake.UpToSequence, snake.HeadHash, snake.SignedAtUtcTicks, snake.KeyId, snake.Algorithm, snake.SignatureBase64
      ];

      string[] expectedPascalAll = [.. ExpectedPascalEntryColumns, "\"UpToSequence\"", "\"HeadHash\"", "\"SignedAtUtcTicks\"", "\"KeyId\"", "\"Algorithm\"", "\"SignatureBase64\""];
      string[] expectedSnakeAll = [.. ExpectedSnakeEntryColumns, "\"up_to_sequence\"", "\"head_hash\"", "\"signed_at_utc_ticks\"", "\"key_id\"", "\"algorithm\"", "\"signature_base64\""];

      await Assert.That(pascalProps).IsEquivalentTo(expectedPascalAll);
      await Assert.That(snakeProps).IsEquivalentTo(expectedSnakeAll);
   }

   [Test]
   public async Task BuildEntriesTableSqlColumnDataTypesAndNullabilityMatchContract()
   {
      var sql = PostgresAuditSchemaSql.BuildEntriesTableSql();

      await Assert.That(sql).Contains("\"Id\" uuid NOT NULL,");
      await Assert.That(sql).Contains("\"OccurredAtUtcTicks\" bigint NOT NULL,");
      await Assert.That(sql).Contains("\"ScopeSequence\" bigint NOT NULL DEFAULT 0,");
      await Assert.That(sql).Contains("\"EventCode\" varchar(128) NOT NULL,");
      await Assert.That(sql).Contains("\"EventVersion\" integer NOT NULL,");
      await Assert.That(sql).Contains("\"Category\" varchar(64) NOT NULL,");
      await Assert.That(sql).Contains("\"Severity\" smallint NOT NULL,");
      await Assert.That(sql).Contains("\"PayloadJson\" text NOT NULL,");
      await Assert.That(sql).Contains("\"ExtraJson\" text NULL,");
      await Assert.That(sql).Contains("\"OperationId\" uuid NULL,");
      await Assert.That(sql).Contains("\"ClientIp\" varchar(64) NULL,");
      await Assert.That(sql).Contains("\"UserAgent\" varchar(512) NULL,");
      await Assert.That(sql).Contains("\"PreviousHash\" varchar(64) NULL,");
      await Assert.That(sql).Contains("\"Hash\" varchar(64) NULL,");
   }

   [Test]
   public async Task BuildCheckpointsTableSqlColumnDataTypesAndPrimaryKeyMatchContract()
   {
      var sql = PostgresAuditSchemaSql.BuildCheckpointsTableSql();

      await Assert.That(sql).Contains("\"Id\" uuid NOT NULL PRIMARY KEY,");
      await Assert.That(sql).Contains("\"ScopeType\" varchar(64) NOT NULL,");
      await Assert.That(sql).Contains("\"ScopeId\" varchar(128) NOT NULL,");
      await Assert.That(sql).Contains("\"UpToSequence\" bigint NOT NULL,");
      await Assert.That(sql).Contains("\"HeadHash\" varchar(64) NOT NULL,");
      await Assert.That(sql).Contains("\"SignedAtUtcTicks\" bigint NOT NULL,");
      await Assert.That(sql).Contains("\"KeyId\" varchar(128) NOT NULL,");
      await Assert.That(sql).Contains("\"Algorithm\" varchar(32) NOT NULL,");
      await Assert.That(sql).Contains("\"SignatureBase64\" varchar(512) NOT NULL");
   }

   [Test]
   public async Task BuildCreateMonthlyPartitionSqlCoversAllTwelveMonthsOfNonLeapYearExactly()
   {
      for (var month = 1; month <= 12; month++)
      {
         var start = new DateTimeOffset(2025, month, 1, 0, 0, 0, TimeSpan.Zero);
         var end = start.AddMonths(1);
         var sql = PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2025, month);

         await Assert.That(sql).Contains($"\"AuditLogs_2025_{month.ToString("D2", CultureInfo.InvariantCulture)}\"");
         await Assert.That(sql).Contains($"FROM ({start.UtcTicks.ToString(CultureInfo.InvariantCulture)}) TO ({end.UtcTicks.ToString(CultureInfo.InvariantCulture)})");
      }
   }

   [Test]
   public async Task DefaultNullOptionsProduceExpectedDefaultTableAndIndexDdl()
   {
      var entriesSql = PostgresAuditSchemaSql.BuildEntriesTableSql(options: null);
      var partitionedSql = PostgresAuditSchemaSql.BuildPartitionedParentTableSql(options: null);
      var checkpointsSql = PostgresAuditSchemaSql.BuildCheckpointsTableSql(options: null);

      await Assert.That(entriesSql).Contains("CREATE TABLE IF NOT EXISTS \"AuditLogs\"");
      await Assert.That(entriesSql).Contains("IX_AuditLogs_Scope_Time");
      await Assert.That(entriesSql).Contains("IX_AuditLogs_Scope_Seq");
      await Assert.That(entriesSql).DoesNotContain("IX_AuditLogs_Actor_Time");

      await Assert.That(partitionedSql).Contains("PARTITION BY RANGE (\"OccurredAtUtcTicks\");");
      await Assert.That(checkpointsSql).Contains("CREATE TABLE IF NOT EXISTS \"AuditCheckpoints\"");
   }

   private static string[] ExtractCopyColumns(string copyCommand)
   {
      var openParen = copyCommand.IndexOf('(', StringComparison.Ordinal);
      var closeParen = copyCommand.IndexOf(')', openParen + 1);

      return copyCommand[(openParen + 1)..closeParen].Split(", ");
   }

   private static string[] ExtractTableDefinitionColumns(string createTableSql)
   {
      var columns = new List<string>();
      var lines = createTableSql.Split('\n');

      for (var i = 0; i < lines.Length; i++)
      {
         var line = lines[i].Trim();

         if (line.StartsWith("CREATE TABLE", StringComparison.Ordinal))
         {
            continue;
         }

         if (line.StartsWith("PRIMARY KEY", StringComparison.Ordinal) || line.StartsWith(')'))
         {
            break;
         }

         if (line.StartsWith('"'))
         {
            var endQuote = line.IndexOf('"', 1);
            columns.Add(line[..(endQuote + 1)]);
         }
      }

      return [.. columns];
   }
}
