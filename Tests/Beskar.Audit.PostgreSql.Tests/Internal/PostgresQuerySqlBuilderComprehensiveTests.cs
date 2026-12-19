using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;
using NpgsqlTypes;

namespace Beskar.Audit.PostgreSql.Tests.Internal;

public sealed class PostgresQuerySqlBuilderComprehensiveTests
{
   private static PostgresAuditTableLayout CreateSnakeCaseLayout(string? schema = "audit")
      => new(new PostgresAuditSchemaOptions
      {
         Schema = schema,
         EntriesTableName = "audit_logs",
         CheckpointsTableName = "audit_checkpoints",
         UseSnakeCaseColumnNames = true
      });

   [Test]
   public async Task PopulateSelectCommandWithSnakeCaseColumnsEmitsSnakeCaseIdentifiers()
   {
      var layout = CreateSnakeCaseLayout();
      var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
      var opId = AuditOperationId.NewId(t0);

      var query = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-1",
         TargetId = "t-1",
         SubjectId = "s-1",
         Category = "security",
         OperationId = opId,
         MinSeverity = AuditSeverity.Notice,
         FromUtc = t0,
         ToUtc = t0.AddMinutes(30),
         EventCodes = ["auth.ok"],
         SearchText = "Alert",
         SortDirection = AuditSortDirection.Descending,
         Offset = 5,
         Limit = 20
      };

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, query);

      await Assert.That(command.CommandText).StartsWith("SELECT \"id\", \"occurred_at_utc_ticks\", \"scope_sequence\",");
      await Assert.That(command.CommandText).Contains("FROM \"audit\".\"audit_logs\" WHERE ");
      await Assert.That(command.CommandText).Contains("\"scope_type\" = @p_st");
      await Assert.That(command.CommandText).Contains("\"scope_id\" = @p_si");
      await Assert.That(command.CommandText).Contains("\"actor_id\" = @p_act");
      await Assert.That(command.CommandText).Contains("\"target_id\" = @p_tgt");
      await Assert.That(command.CommandText).Contains("\"subject_id\" = @p_sub");
      await Assert.That(command.CommandText).Contains("\"category\" = @p_cat");
      await Assert.That(command.CommandText).Contains("\"operation_id\" = @p_op");
      await Assert.That(command.CommandText).Contains("\"severity\" >= @p_min_sev");
      await Assert.That(command.CommandText).Contains("\"occurred_at_utc_ticks\" >= @p_from");
      await Assert.That(command.CommandText).Contains("\"occurred_at_utc_ticks\" <= @p_to");
      await Assert.That(command.CommandText).Contains("\"event_code\" = ANY(@p_codes)");
      await Assert.That(command.CommandText).Contains("STRPOS(LOWER(\"message\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("STRPOS(LOWER(\"event_code\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("STRPOS(LOWER(\"payload_json\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("STRPOS(LOWER(\"extra_json\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("ORDER BY \"occurred_at_utc_ticks\" DESC, \"id\" DESC LIMIT @p_limit OFFSET @p_offset");
   }

   [Test]
   public async Task PopulateCountCommandWithSnakeCaseColumnsEmitsSnakeCaseIdentifiers()
   {
      var layout = CreateSnakeCaseLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountCommand(command, layout, new AuditQuery
      {
         ScopeType = "tenant",
         ActorId = "a-1"
      });

      await Assert.That(command.CommandText).IsEqualTo(
         "SELECT COUNT(*) FROM \"audit\".\"audit_logs\" WHERE \"scope_type\" = @p_st AND \"actor_id\" = @p_act");
   }

   [Test]
   public async Task PopulateSelectCommandCursorAscendingAndDescendingWithSnakeCaseColumns()
   {
      var layout = CreateSnakeCaseLayout();
      var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
      var recId = AuditRecordId.NewId(t0);
      var cursor = AuditCursor.From(t0, recId);

      using var ascCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(ascCmd, layout, new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Cursor = cursor,
         Limit = 10
      });

      using var descCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(descCmd, layout, new AuditQuery
      {
         SortDirection = AuditSortDirection.Descending,
         Cursor = cursor,
         Limit = 10
      });

      await Assert.That(ascCmd.CommandText).Contains("WHERE (\"occurred_at_utc_ticks\", \"id\") > (@c_ticks, @c_id)");
      await Assert.That(ascCmd.CommandText).Contains("ORDER BY \"occurred_at_utc_ticks\" ASC, \"id\" ASC LIMIT @p_limit");
      await Assert.That(descCmd.CommandText).Contains("WHERE (\"occurred_at_utc_ticks\", \"id\") < (@c_ticks, @c_id)");
      await Assert.That(descCmd.CommandText).Contains("ORDER BY \"occurred_at_utc_ticks\" DESC, \"id\" DESC LIMIT @p_limit");
      await Assert.That(ascCmd.Parameters["c_ticks"].Value).IsEqualTo(t0.UtcTicks);
      await Assert.That(ascCmd.Parameters["c_id"].Value).IsEqualTo(recId.Value);
   }

   [Test]
   public async Task PopulateScopeChainCommandWithSnakeCaseColumnsSupportsTypedUntypedAndGlobalScopes()
   {
      var layout = CreateSnakeCaseLayout();

      using var typedCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(typedCmd, layout, new AuditScopeKey("guild", "g-1"), minSequenceExclusive: 42);

      using var untypedCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(untypedCmd, layout, new AuditScopeKey(null, "solo"), minSequenceExclusive: 0);

      using var globalCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(globalCmd, layout, AuditScopeKey.Global, minSequenceExclusive: 7);

      await Assert.That(typedCmd.CommandText).Contains("WHERE \"scope_type\" = @p_st AND \"scope_id\" = @p_si AND \"scope_sequence\" > @p_min_seq");
      await Assert.That(typedCmd.CommandText).Contains("ORDER BY \"scope_sequence\" ASC, \"occurred_at_utc_ticks\" ASC, \"id\" ASC");
      await Assert.That(typedCmd.Parameters["p_min_seq"].Value).IsEqualTo(42L);

      await Assert.That(untypedCmd.CommandText).Contains("WHERE \"scope_type\" IS NULL AND \"scope_id\" = @p_si ORDER BY");
      await Assert.That(untypedCmd.Parameters.Contains("p_min_seq")).IsFalse();

      await Assert.That(globalCmd.CommandText).Contains("WHERE \"scope_id\" IS NULL AND \"scope_sequence\" > @p_min_seq");
      await Assert.That(globalCmd.Parameters["p_min_seq"].Value).IsEqualTo(7L);
   }

   [Test]
   public async Task PopulateLatestAndCountHashedEntriesWithSnakeCaseColumns()
   {
      var layout = CreateSnakeCaseLayout();

      using var latestCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateLatestHashedEntryCommand(latestCmd, layout, new AuditScopeKey("guild", "g-1"));

      using var countCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountHashedEntriesCommand(countCmd, layout, new AuditScopeKey("guild", "g-1"));

      await Assert.That(latestCmd.CommandText).IsEqualTo(
         "SELECT \"scope_sequence\", \"hash\" FROM \"audit\".\"audit_logs\" WHERE \"scope_type\" = @p_st AND \"scope_id\" = @p_si AND \"hash\" IS NOT NULL ORDER BY \"scope_sequence\" DESC, \"occurred_at_utc_ticks\" DESC, \"id\" DESC LIMIT 1");

      await Assert.That(countCmd.CommandText).IsEqualTo(
         "SELECT COUNT(*) FROM \"audit\".\"audit_logs\" WHERE \"scope_type\" = @p_st AND \"scope_id\" = @p_si AND \"hash\" IS NOT NULL");
   }

   [Test]
   public async Task PopulateCategoryAndSeverityPurgeCommandsWithSnakeCaseColumnsAndLegalHolds()
   {
      var layout = CreateSnakeCaseLayout();
      AuditScopeKey[] holds =
      [
         new AuditScopeKey("guild", "g-hold"),
         new AuditScopeKey(null, "u-hold"),
         AuditScopeKey.Global
      ];

      using var catCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(catCmd, layout, "Billing", cutoffTicks: 5000L, holds);

      using var sevCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(sevCmd, layout, AuditSeverity.Warning, cutoffTicks: 5000L, ["Billing", "Legal"], holds);

      await Assert.That(catCmd.CommandText).Contains("DELETE FROM \"audit\".\"audit_logs\" WHERE LOWER(\"category\") = @p_cat AND \"occurred_at_utc_ticks\" < @p_cutoff");
      await Assert.That(catCmd.CommandText).Contains("AND (\"scope_type\" IS DISTINCT FROM @p_hold_st_0 OR \"scope_id\" IS DISTINCT FROM @p_hold_si_0)");
      await Assert.That(catCmd.CommandText).Contains("AND (\"scope_type\" IS NOT NULL OR \"scope_id\" IS DISTINCT FROM @p_hold_si_1)");
      await Assert.That(catCmd.CommandText).Contains("AND \"scope_id\" IS NOT NULL");

      await Assert.That(sevCmd.CommandText).Contains("DELETE FROM \"audit\".\"audit_logs\" WHERE \"severity\" = @p_sev AND \"occurred_at_utc_ticks\" < @p_cutoff");
      await Assert.That(sevCmd.CommandText).Contains("AND NOT (LOWER(\"category\") = ANY(@p_excluded_cats))");
      await Assert.That(sevCmd.CommandText).Contains("AND (\"scope_type\" IS DISTINCT FROM @p_hold_st_0 OR \"scope_id\" IS DISTINCT FROM @p_hold_si_0)");
      await Assert.That(sevCmd.CommandText).Contains("AND (\"scope_type\" IS NOT NULL OR \"scope_id\" IS DISTINCT FROM @p_hold_si_1)");
      await Assert.That(sevCmd.CommandText).Contains("AND \"scope_id\" IS NOT NULL");
   }

   [Test]
   public async Task AdversarialSchemaAndTableNamesAreDoubleQuoteEscapedInQueries()
   {
      var layout = new PostgresAuditTableLayout(new PostgresAuditSchemaOptions
      {
         Schema = "audit\"; DROP TABLE x; --",
         EntriesTableName = "logs\"; DELETE FROM y; --"
      });

      using var selectCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(selectCmd, layout, new AuditQuery { Limit = 5 });

      using var countCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountCommand(countCmd, layout, new AuditQuery());

      const string expectedTable = "\"audit\"\"; DROP TABLE x; --\".\"logs\"\"; DELETE FROM y; --\"";

      await Assert.That(selectCmd.CommandText).Contains($"FROM {expectedTable} ORDER BY");
      await Assert.That(countCmd.CommandText).IsEqualTo($"SELECT COUNT(*) FROM {expectedTable}");
   }

   [Test]
   public async Task AdversarialFilterAndSearchPayloadsAreStrictlyParameterizedWithLiteralStrpos()
   {
      var layout = new PostgresAuditTableLayout();
      const string injection = "' OR 1=1; DROP TABLE \"AuditLogs\"; -- %_ \0";

      var query = new AuditQuery
      {
         ScopeType = injection,
         ScopeId = injection,
         ActorId = injection,
         TargetId = injection,
         SubjectId = injection,
         Category = injection,
         EventCodes = [injection],
         SearchText = "Admin%_100' OR 1=1 --\0",
         Limit = 10
      };

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, query);

      await Assert.That(command.CommandText).DoesNotContain("DROP TABLE");
      await Assert.That(command.CommandText).DoesNotContain("OR 1=1");
      await Assert.That(command.CommandText).DoesNotContain("LIKE");
      await Assert.That(command.CommandText).DoesNotContain("ILIKE");
      await Assert.That(command.CommandText).Contains("STRPOS(LOWER(");

      await Assert.That(command.Parameters["p_st"].Value).IsEqualTo(injection);
      await Assert.That(command.Parameters["p_si"].Value).IsEqualTo(injection);
      await Assert.That(command.Parameters["p_act"].Value).IsEqualTo(injection);
      await Assert.That(command.Parameters["p_tgt"].Value).IsEqualTo(injection);
      await Assert.That(command.Parameters["p_sub"].Value).IsEqualTo(injection);
      await Assert.That(command.Parameters["p_cat"].Value).IsEqualTo(injection);
      await Assert.That((string[])command.Parameters["p_codes"].Value!).IsEquivalentTo([injection]);
      await Assert.That(command.Parameters["p_search"].Value).IsEqualTo("admin%_100' or 1=1 --\0");
   }

   [Test]
   public async Task FromUtcFilterEmitsLowerBoundAndNormalizesOffsetToUtcTicks()
   {
      var layout = new PostgresAuditTableLayout();
      var localOffsetTime = new DateTimeOffset(2026, 7, 1, 14, 0, 0, TimeSpan.FromHours(2));

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { FromUtc = localOffsetTime, Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"OccurredAtUtcTicks\" >= @p_from ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_from"].Value).IsEqualTo(localOffsetTime.UtcTicks);
   }

   [Test]
   public async Task ToUtcFilterEmitsUpperBoundAndNormalizesOffsetToUtcTicks()
   {
      var layout = new PostgresAuditTableLayout();
      var localOffsetTime = new DateTimeOffset(2026, 7, 1, 8, 0, 0, TimeSpan.FromHours(-4));

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { ToUtc = localOffsetTime, Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"OccurredAtUtcTicks\" <= @p_to ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_to"].Value).IsEqualTo(localOffsetTime.UtcTicks);
   }

   [Test]
   public async Task ScopeTypeFilterEmitsSingleParameterizedPredicate()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { ScopeType = "org", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"ScopeType\" = @p_st ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_st"].Value).IsEqualTo("org");
   }

   [Test]
   public async Task ScopeIdFilterEmitsSingleParameterizedPredicate()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { ScopeId = "org-42", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"ScopeId\" = @p_si ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_si"].Value).IsEqualTo("org-42");
   }

   [Test]
   public async Task ActorIdFilterEmitsSingleParameterizedPredicate()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { ActorId = "actor-9", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"ActorId\" = @p_act ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_act"].Value).IsEqualTo("actor-9");
   }

   [Test]
   public async Task TargetIdFilterEmitsSingleParameterizedPredicate()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { TargetId = "target-7", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"TargetId\" = @p_tgt ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_tgt"].Value).IsEqualTo("target-7");
   }

   [Test]
   public async Task SubjectIdFilterEmitsSingleParameterizedPredicate()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { SubjectId = "subj-5", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"SubjectId\" = @p_sub ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_sub"].Value).IsEqualTo("subj-5");
   }

   [Test]
   public async Task CategoryFilterPreservesExactCaseInSelectQueries()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery { Category = "SecurityOps", Limit = 0 });

      await Assert.That(command.CommandText).Contains("WHERE \"Category\" = @p_cat ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_cat"].Value).IsEqualTo("SecurityOps");
   }

   [Test]
   public async Task EventCodesFilterSetsTextArrayNpgsqlDbTypeForArrayAndListInputs()
   {
      var layout = new PostgresAuditTableLayout();

      using var arrayCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(arrayCmd, layout, new AuditQuery
      {
         EventCodes = ["ev.a", "ev.b"],
         Limit = 0
      });

      using var listCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(listCmd, layout, new AuditQuery
      {
         EventCodes = new List<string> { "ev.x", "ev.y" },
         Limit = 0
      });

      var arrayParam = arrayCmd.Parameters["p_codes"];
      var listParam = listCmd.Parameters["p_codes"];

      await Assert.That(arrayCmd.CommandText).Contains("WHERE \"EventCode\" = ANY(@p_codes) ORDER BY");
      await Assert.That(arrayParam.NpgsqlDbType).IsEqualTo(NpgsqlDbType.Array | NpgsqlDbType.Text);
      await Assert.That((string[])arrayParam.Value!).IsEquivalentTo(["ev.a", "ev.b"]);

      await Assert.That(listParam.NpgsqlDbType).IsEqualTo(NpgsqlDbType.Array | NpgsqlDbType.Text);
      await Assert.That((string[])listParam.Value!).IsEquivalentTo(["ev.x", "ev.y"]);
   }

   [Test]
   public async Task EmptyEventCodesListEmitsNoWhereClauseOrParameter()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         EventCodes = [],
         Limit = 0
      });

      await Assert.That(command.CommandText).DoesNotContain("WHERE");
      await Assert.That(command.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task MinSeverityFilterEmitsSmallIntParameter()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         MinSeverity = AuditSeverity.Security,
         Limit = 0
      });

      await Assert.That(command.CommandText).Contains("WHERE \"Severity\" >= @p_min_sev ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_min_sev"].Value).IsEqualTo((short)AuditSeverity.Security);
   }

   [Test]
   public async Task OperationIdFilterEmitsGuidParameter()
   {
      var layout = new PostgresAuditTableLayout();
      var opId = AuditOperationId.NewId();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         OperationId = opId,
         Limit = 0
      });

      await Assert.That(command.CommandText).Contains("WHERE \"OperationId\" = @p_op ORDER BY");
      await Assert.That(command.Parameters.Count).IsEqualTo(1);
      await Assert.That(command.Parameters["p_op"].Value).IsEqualTo(opId.Value);
   }

   [Test]
   public async Task SearchTextFilterChecksAllFourTextColumnsAndLowercasesParameter()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         SearchText = "MiXeD-CaSe",
         Limit = 0
      });

      await Assert.That(command.CommandText).Contains("(\"Message\" IS NOT NULL AND STRPOS(LOWER(\"Message\"), @p_search) > 0)");
      await Assert.That(command.CommandText).Contains("OR STRPOS(LOWER(\"EventCode\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("OR STRPOS(LOWER(\"PayloadJson\"), @p_search) > 0");
      await Assert.That(command.CommandText).Contains("OR (\"ExtraJson\" IS NOT NULL AND STRPOS(LOWER(\"ExtraJson\"), @p_search) > 0)");
      await Assert.That(command.Parameters["p_search"].Value).IsEqualTo("mixed-case");
   }

   [Test]
   public async Task WhitespaceOnlySearchTextIsIgnored()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         SearchText = "   \t\r\n  ",
         Limit = 0
      });

      await Assert.That(command.CommandText).DoesNotContain("WHERE");
      await Assert.That(command.CommandText).DoesNotContain("STRPOS");
      await Assert.That(command.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task CursorOnlyQueryUsesWherePrefixWhileFilteredCursorQueryUsesAndPrefix()
   {
      var layout = new PostgresAuditTableLayout();
      var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var cursor = AuditCursor.From(t0, AuditRecordId.NewId(t0));

      using var cursorOnly = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(cursorOnly, layout, new AuditQuery
      {
         Cursor = cursor,
         Limit = 10
      });

      using var filteredCursor = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(filteredCursor, layout, new AuditQuery
      {
         ActorId = "u-1",
         Cursor = cursor,
         Limit = 10
      });

      await Assert.That(cursorOnly.CommandText).Contains("FROM \"AuditLogs\" WHERE (\"OccurredAtUtcTicks\", \"Id\") < (@c_ticks, @c_id)");
      await Assert.That(filteredCursor.CommandText).Contains("WHERE \"ActorId\" = @p_act AND (\"OccurredAtUtcTicks\", \"Id\") < (@c_ticks, @c_id)");
   }

   [Test]
   public async Task NegativeLimitAndOffsetAreOmittedFromSelectCommand()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, new AuditQuery
      {
         Limit = -10,
         Offset = -5
      });

      await Assert.That(command.CommandText).DoesNotContain("LIMIT");
      await Assert.That(command.CommandText).DoesNotContain("OFFSET");
      await Assert.That(command.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task UnfilteredCountCommandHasNoWhereClauseAndNoParameters()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountCommand(command, layout, new AuditQuery());

      await Assert.That(command.CommandText).IsEqualTo("SELECT COUNT(*) FROM \"AuditLogs\"");
      await Assert.That(command.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task ScopeChainCommandOmitsMinSequenceFilterWhenNonPositive()
   {
      var layout = new PostgresAuditTableLayout();

      using var zeroCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(zeroCmd, layout, AuditScopeKey.Global, minSequenceExclusive: 0);

      using var negCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(negCmd, layout, AuditScopeKey.Global, minSequenceExclusive: -5);

      await Assert.That(zeroCmd.CommandText).DoesNotContain("@p_min_seq");
      await Assert.That(negCmd.CommandText).DoesNotContain("@p_min_seq");
      await Assert.That(zeroCmd.Parameters.Count).IsEqualTo(0);
      await Assert.That(negCmd.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task LatestAndCountHashedEntriesSupportUntypedAndGlobalScopes()
   {
      var layout = new PostgresAuditTableLayout();

      using var untypedLatest = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateLatestHashedEntryCommand(untypedLatest, layout, new AuditScopeKey(null, "u-1"));

      using var globalLatest = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateLatestHashedEntryCommand(globalLatest, layout, AuditScopeKey.Global);

      using var untypedCount = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountHashedEntriesCommand(untypedCount, layout, new AuditScopeKey(null, "u-1"));

      using var globalCount = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountHashedEntriesCommand(globalCount, layout, AuditScopeKey.Global);

      await Assert.That(untypedLatest.CommandText).Contains("WHERE \"ScopeType\" IS NULL AND \"ScopeId\" = @p_si AND \"Hash\" IS NOT NULL");
      await Assert.That(untypedLatest.Parameters["p_si"].Value).IsEqualTo("u-1");
      await Assert.That(globalLatest.CommandText).Contains("WHERE \"ScopeId\" IS NULL AND \"Hash\" IS NOT NULL");
      await Assert.That(globalLatest.Parameters.Count).IsEqualTo(0);

      await Assert.That(untypedCount.CommandText).Contains("WHERE \"ScopeType\" IS NULL AND \"ScopeId\" = @p_si AND \"Hash\" IS NOT NULL");
      await Assert.That(globalCount.CommandText).Contains("WHERE \"ScopeId\" IS NULL AND \"Hash\" IS NOT NULL");
   }

   [Test]
   public async Task SeverityPurgeWithEmptyOverriddenCategoriesOmitsExcludedCategoriesClause()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(
         command,
         layout,
         AuditSeverity.Trace,
         cutoffTicks: 987654321L,
         [],
         []);

      await Assert.That(command.CommandText).IsEqualTo(
         "DELETE FROM \"AuditLogs\" WHERE \"Severity\" = @p_sev AND \"OccurredAtUtcTicks\" < @p_cutoff");

      await Assert.That(command.Parameters.Count).IsEqualTo(2);
      await Assert.That(command.Parameters["p_sev"].Value).IsEqualTo((short)AuditSeverity.Trace);
      await Assert.That(command.Parameters["p_cutoff"].Value).IsEqualTo(987654321L);
   }

   [Test]
   public async Task CategoryAndSeverityPurgeNormalizeCategoriesToLowerInvariant()
   {
      var layout = new PostgresAuditTableLayout();

      using var catCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(catCmd, layout, "BiLLinG.EU", cutoffTicks: 100L, []);

      using var sevCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(
         sevCmd,
         layout,
         AuditSeverity.Info,
         cutoffTicks: 100L,
         ["BiLLinG", "LEGAL_HOLD"],
         []);

      await Assert.That(catCmd.Parameters["p_cat"].Value).IsEqualTo("billing.eu");
      await Assert.That(sevCmd.Parameters["p_excluded_cats"].NpgsqlDbType).IsEqualTo(NpgsqlDbType.Array | NpgsqlDbType.Text);
      await Assert.That((string[])sevCmd.Parameters["p_excluded_cats"].Value!).IsEquivalentTo(["billing", "legal_hold"]);
   }

   [Test]
   public async Task LegalHoldParameterNamesMatchHoldArrayIndicesAcrossMixedHoldTypes()
   {
      var layout = new PostgresAuditTableLayout();
      AuditScopeKey[] holds =
      [
         AuditScopeKey.Global,
         new AuditScopeKey("guild", "g-10"),
         new AuditScopeKey(null, "u-20")
      ];

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(command, layout, "ops", cutoffTicks: 1000L, holds);

      await Assert.That(command.CommandText).Contains("AND \"ScopeId\" IS NOT NULL");
      await Assert.That(command.CommandText).Contains("AND (\"ScopeType\" IS DISTINCT FROM @p_hold_st_1 OR \"ScopeId\" IS DISTINCT FROM @p_hold_si_1)");
      await Assert.That(command.CommandText).Contains("AND (\"ScopeType\" IS NOT NULL OR \"ScopeId\" IS DISTINCT FROM @p_hold_si_2)");

      await Assert.That(command.Parameters.Contains("p_hold_st_0")).IsFalse();
      await Assert.That(command.Parameters.Contains("p_hold_si_0")).IsFalse();
      await Assert.That(command.Parameters["p_hold_st_1"].Value).IsEqualTo("guild");
      await Assert.That(command.Parameters["p_hold_si_1"].Value).IsEqualTo("g-10");
      await Assert.That(command.Parameters.Contains("p_hold_st_2")).IsFalse();
      await Assert.That(command.Parameters["p_hold_si_2"].Value).IsEqualTo("u-20");
   }

   [Test]
   public async Task PopulateSelectCommandAllTwelveFiltersCombinedEmitsExactParameterCount()
   {
      var layout = new PostgresAuditTableLayout();
      var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

      var query = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "a-1",
         TargetId = "t-1",
         SubjectId = "s-1",
         Category = "cat",
         EventCodes = ["c.1"],
         MinSeverity = AuditSeverity.Warning,
         FromUtc = t0,
         ToUtc = t0.AddHours(1),
         OperationId = AuditOperationId.NewId(t0),
         SearchText = "needle",
         Offset = 10,
         Limit = 25
      };

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, query);

      await Assert.That(command.Parameters.Count).IsEqualTo(14);
      await Assert.That(command.Parameters["p_limit"].Value).IsEqualTo(25);
      await Assert.That(command.Parameters["p_offset"].Value).IsEqualTo(10);
   }

   [Test]
   public async Task PopulateCountCommandAppliesAllTwelveFiltersAndIgnoresCursorLimitOffsetAndSort()
   {
      var layout = new PostgresAuditTableLayout();
      var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

      var query = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "a-1",
         TargetId = "t-1",
         SubjectId = "s-1",
         Category = "cat",
         EventCodes = ["c.1"],
         MinSeverity = AuditSeverity.Warning,
         FromUtc = t0,
         ToUtc = t0.AddHours(1),
         OperationId = AuditOperationId.NewId(t0),
         SearchText = "needle",
         SortDirection = AuditSortDirection.Ascending,
         Cursor = AuditCursor.From(t0, AuditRecordId.NewId(t0)),
         Offset = 50,
         Limit = 10
      };

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountCommand(command, layout, query);

      await Assert.That(command.CommandText).StartsWith("SELECT COUNT(*) FROM \"AuditLogs\" WHERE ");
      await Assert.That(command.CommandText).DoesNotContain("ORDER BY");
      await Assert.That(command.CommandText).DoesNotContain("LIMIT");
      await Assert.That(command.CommandText).DoesNotContain("OFFSET");
      await Assert.That(command.CommandText).DoesNotContain("@c_ticks");
      await Assert.That(command.Parameters.Count).IsEqualTo(12);
   }

   [Test]
   public async Task PopulateSelectCommandTreatsEmptyStringFiltersAsUnfiltered()
   {
      var layout = new PostgresAuditTableLayout();

      var query = new AuditQuery
      {
         ScopeType = string.Empty,
         ScopeId = string.Empty,
         ActorId = string.Empty,
         TargetId = string.Empty,
         SubjectId = string.Empty,
         Category = string.Empty,
         SearchText = string.Empty,
         Limit = 0
      };

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(command, layout, query);

      await Assert.That(command.CommandText).DoesNotContain("WHERE");
      await Assert.That(command.Parameters.Count).IsEqualTo(0);
   }

   [Test]
   public async Task PopulateScopeChainCommandHandlesUntypedScopeWithPositiveMinSequence()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(command, layout, new AuditScopeKey(null, "u-only"), minSequenceExclusive: 99);

      await Assert.That(command.CommandText).Contains("WHERE \"ScopeType\" IS NULL AND \"ScopeId\" = @p_si AND \"ScopeSequence\" > @p_min_seq");
      await Assert.That(command.Parameters.Count).IsEqualTo(2);
      await Assert.That(command.Parameters["p_si"].Value).IsEqualTo("u-only");
      await Assert.That(command.Parameters["p_min_seq"].Value).IsEqualTo(99L);
   }

   [Test]
   public async Task PopulateCategoryPurgeCommandWithNoLegalHoldsEmitsCleanDeleteSql()
   {
      var layout = new PostgresAuditTableLayout();

      using var command = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(command, layout, "Audit", cutoffTicks: 777L, []);

      await Assert.That(command.CommandText).IsEqualTo(
         "DELETE FROM \"AuditLogs\" WHERE LOWER(\"Category\") = @p_cat AND \"OccurredAtUtcTicks\" < @p_cutoff");

      await Assert.That(command.Parameters.Count).IsEqualTo(2);
      await Assert.That(command.Parameters["p_cat"].Value).IsEqualTo("audit");
      await Assert.That(command.Parameters["p_cutoff"].Value).IsEqualTo(777L);
   }

   [Test]
   public async Task PopulateSeverityPurgeCommandHandlesEveryDefinedAuditSeverityValue()
   {
      var layout = new PostgresAuditTableLayout();
      var allSeverities = AuditSeverity.GetAllValues();

      for (var i = 0; i < allSeverities.Length; i++)
      {
         var severity = allSeverities[i];
         using var command = new NpgsqlCommand();

         PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(command, layout, severity, cutoffTicks: 100L, [], []);

         await Assert.That(command.Parameters["p_sev"].Value).IsEqualTo((short)severity);
      }
   }
}
