using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Tests.Internal;

public sealed class PostgresQuerySqlBuilderTests
{
   [Test]
   public async Task QuerySqlBuilderEmitsAllFiltersKeysetCursorsLimitsOffsetsAndCountQueries()
   {
      var layout = new PostgresAuditTableLayout(new PostgresAuditSchemaOptions { Schema = "audit" });
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var opId = AuditOperationId.NewId(t0);
      var recId = AuditRecordId.NewId(t0);
      var cursor = AuditCursor.From(t0, recId);

      using var unfilteredCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(unfilteredCmd, layout, new AuditQuery { Limit = 0 });
      await Assert.That(unfilteredCmd.CommandText).DoesNotContain("WHERE");
      await Assert.That(unfilteredCmd.CommandText).Contains("ORDER BY \"OccurredAtUtcTicks\" DESC, \"Id\" DESC");

      var fullQuery = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-1",
         TargetId = "t-1",
         SubjectId = "sub-1",
         Category = "security",
         OperationId = opId,
         MinSeverity = AuditSeverity.Warning,
         FromUtc = t0,
         ToUtc = t0.AddHours(1),
         EventCodes = ["a.1", "b.2"],
         SearchText = "raid",
         SortDirection = AuditSortDirection.Ascending,
         Cursor = cursor,
         Offset = 99,
         Limit = 25
      };

      using var selectCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(selectCmd, layout, fullQuery);

      await Assert.That(selectCmd.CommandText).Contains("\"ScopeType\" = @p_st");
      await Assert.That(selectCmd.CommandText).Contains("\"ScopeId\" = @p_si");
      await Assert.That(selectCmd.CommandText).Contains("\"ActorId\" = @p_act");
      await Assert.That(selectCmd.CommandText).Contains("\"TargetId\" = @p_tgt");
      await Assert.That(selectCmd.CommandText).Contains("\"SubjectId\" = @p_sub");
      await Assert.That(selectCmd.CommandText).Contains("\"Category\" = @p_cat");
      await Assert.That(selectCmd.CommandText).Contains("\"OperationId\" = @p_op");
      await Assert.That(selectCmd.CommandText).Contains("\"Severity\" >= @p_min_sev");
      await Assert.That(selectCmd.CommandText).Contains("\"OccurredAtUtcTicks\" >= @p_from");
      await Assert.That(selectCmd.CommandText).Contains("\"OccurredAtUtcTicks\" <= @p_to");
      await Assert.That(selectCmd.CommandText).Contains("\"EventCode\" = ANY(@p_codes)");
      await Assert.That(selectCmd.CommandText).Contains("STRPOS(LOWER(\"Message\"), @p_search) > 0");
      await Assert.That(selectCmd.CommandText).Contains("(\"OccurredAtUtcTicks\", \"Id\") > (@c_ticks, @c_id)");
      await Assert.That(selectCmd.CommandText).Contains("ORDER BY \"OccurredAtUtcTicks\" ASC, \"Id\" ASC");
      await Assert.That(selectCmd.CommandText).Contains("LIMIT @p_limit");
      await Assert.That(selectCmd.CommandText).DoesNotContain("OFFSET @p_offset");
      await Assert.That(selectCmd.Parameters["p_op"].Value).IsEqualTo(opId.Value);
      await Assert.That(selectCmd.Parameters["c_id"].Value).IsEqualTo(recId.Value);

      using var descCursorCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(descCursorCmd, layout, new AuditQuery
      {
         SortDirection = AuditSortDirection.Descending,
         Cursor = cursor,
         Limit = 10
      });

      await Assert.That(descCursorCmd.CommandText).Contains("(\"OccurredAtUtcTicks\", \"Id\") < (@c_ticks, @c_id)");

      using var offsetCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSelectCommand(offsetCmd, layout, new AuditQuery
      {
         Offset = 15,
         Limit = 10
      });

      await Assert.That(offsetCmd.CommandText).Contains("OFFSET @p_offset");
      await Assert.That(offsetCmd.Parameters["p_offset"].Value).IsEqualTo(15);

      using var countCmd = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountCommand(countCmd, layout, new AuditQuery { Category = "billing" });

      await Assert.That(countCmd.CommandText).StartsWith("SELECT COUNT(*) FROM \"audit\".\"AuditLogs\" WHERE ");
      await Assert.That(countCmd.Parameters["p_cat"].Value).IsEqualTo("billing");
   }

   [Test]
   public async Task QuerySqlBuilderEmitsScopeChainLatestHashAndRetentionPurgeCommandsWithLegalHolds()
   {
      var layout = new PostgresAuditTableLayout();

      using var typedChain = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(typedChain, layout, new AuditScopeKey("guild", "g-1"), minSequenceExclusive: 5);
      await Assert.That(typedChain.CommandText).Contains("\"ScopeType\" = @p_st AND \"ScopeId\" = @p_si");
      await Assert.That(typedChain.CommandText).Contains("\"ScopeSequence\" > @p_min_seq");
      await Assert.That(typedChain.CommandText).Contains("ORDER BY \"ScopeSequence\" ASC, \"OccurredAtUtcTicks\" ASC, \"Id\" ASC");

      using var untypedChain = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(untypedChain, layout, new AuditScopeKey(null, "u-scope"), minSequenceExclusive: 0);
      await Assert.That(untypedChain.CommandText).Contains("\"ScopeType\" IS NULL AND \"ScopeId\" = @p_si");
      await Assert.That(untypedChain.CommandText).DoesNotContain("@p_min_seq");

      using var globalChain = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateScopeChainCommand(globalChain, layout, AuditScopeKey.Global, minSequenceExclusive: 0);
      await Assert.That(globalChain.CommandText).Contains("\"ScopeId\" IS NULL");

      using var latestHash = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateLatestHashedEntryCommand(latestHash, layout, new AuditScopeKey("guild", "g-1"));
      await Assert.That(latestHash.CommandText).Contains("\"Hash\" IS NOT NULL ORDER BY \"ScopeSequence\" DESC, \"OccurredAtUtcTicks\" DESC, \"Id\" DESC LIMIT 1");

      using var countHashed = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCountHashedEntriesCommand(countHashed, layout, new AuditScopeKey("guild", "g-1"));
      await Assert.That(countHashed.CommandText).Contains("SELECT COUNT(*) FROM \"AuditLogs\"");
      await Assert.That(countHashed.CommandText).Contains("\"Hash\" IS NOT NULL");

      AuditScopeKey[] holds =
      [
         new AuditScopeKey("guild", "g-held"),
         new AuditScopeKey(null, "u-held"),
         AuditScopeKey.Global
      ];

      using var categoryPurge = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(categoryPurge, layout, "billing", cutoffTicks: 123456L, holds);

      await Assert.That(categoryPurge.CommandText).Contains("DELETE FROM \"AuditLogs\" WHERE LOWER(\"Category\") = @p_cat AND \"OccurredAtUtcTicks\" < @p_cutoff");
      await Assert.That(categoryPurge.CommandText).Contains("AND (\"ScopeType\" IS DISTINCT FROM @p_hold_st_0 OR \"ScopeId\" IS DISTINCT FROM @p_hold_si_0)");
      await Assert.That(categoryPurge.CommandText).Contains("AND (\"ScopeType\" IS NOT NULL OR \"ScopeId\" IS DISTINCT FROM @p_hold_si_1)");
      await Assert.That(categoryPurge.CommandText).Contains("AND \"ScopeId\" IS NOT NULL");

      using var severityPurge = new NpgsqlCommand();
      PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(severityPurge, layout, AuditSeverity.Info, cutoffTicks: 123456L, ["billing", "legal"], holds);

      await Assert.That(severityPurge.CommandText).Contains("\"Severity\" = @p_sev AND \"OccurredAtUtcTicks\" < @p_cutoff");
      await Assert.That(severityPurge.CommandText).Contains("AND NOT (LOWER(\"Category\") = ANY(@p_excluded_cats))");
      await Assert.That(severityPurge.CommandText).Contains("AND \"ScopeId\" IS NOT NULL");
   }
}
