using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Memory.Writers;
using Npgsql;
using NpgsqlTypes;

namespace Beskar.Audit.PostgreSql.Internal;

internal static class PostgresQuerySqlBuilder
{
   private const int StackCharThreshold = 1024;

   public static void PopulateSelectCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditQuery query)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("SELECT ");
         writer.Write(layout.EntryColumnList);
         writer.Write(" FROM ");
         writer.Write(layout.QualifiedEntriesTable);

         var hasWhere = WriteQueryFilters(ref writer, command, layout, query);
         var ascending = query.SortDirection == AuditSortDirection.Ascending;

         if (query.Cursor is { } cursor)
         {
            WriteConditionPrefix(ref writer, ref hasWhere);

            writer.Add('(');
            writer.Write(layout.OccurredAtUtcTicks);
            writer.Write(", ");
            writer.Write(layout.Id);
            writer.Write(ascending ? ") > (@c_ticks, @c_id)" : ") < (@c_ticks, @c_id)");

            command.Parameters.Add(new NpgsqlParameter<long>("c_ticks", cursor.OccurredAtUtcTicks));
            command.Parameters.Add(new NpgsqlParameter<Guid>("c_id", cursor.RecordId.Value));
         }

         writer.Write(" ORDER BY ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(ascending ? " ASC, " : " DESC, ");
         writer.Write(layout.Id);
         writer.Write(ascending ? " ASC" : " DESC");

         if (query.Limit > 0)
         {
            writer.Write(" LIMIT @p_limit");
            command.Parameters.Add(new NpgsqlParameter<int>("p_limit", query.Limit));
         }

         if (!query.Cursor.HasValue && query.Offset > 0)
         {
            writer.Write(" OFFSET @p_offset");
            command.Parameters.Add(new NpgsqlParameter<int>("p_offset", query.Offset));
         }

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateCountCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditQuery query)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("SELECT COUNT(*) FROM ");
         writer.Write(layout.QualifiedEntriesTable);

         WriteQueryFilters(ref writer, command, layout, query);

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateScopeChainCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditScopeKey scope,
      long minSequenceExclusive)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("SELECT ");
         writer.Write(layout.EntryColumnList);
         writer.Write(" FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE ");

         WriteScopeFilter(ref writer, command, layout, scope);

         if (minSequenceExclusive > 0)
         {
            writer.Write(" AND ");
            writer.Write(layout.ScopeSequence);
            writer.Write(" > @p_min_seq");

            command.Parameters.Add(new NpgsqlParameter<long>("p_min_seq", minSequenceExclusive));
         }

         writer.Write(" ORDER BY ");
         writer.Write(layout.ScopeSequence);
         writer.Write(" ASC, ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" ASC, ");
         writer.Write(layout.Id);
         writer.Write(" ASC");

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateLatestHashedEntryCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditScopeKey scope)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("SELECT ");
         writer.Write(layout.ScopeSequence);
         writer.Write(", ");
         writer.Write(layout.Hash);
         writer.Write(" FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE ");

         WriteScopeFilter(ref writer, command, layout, scope);

         writer.Write(" AND ");
         writer.Write(layout.Hash);
         writer.Write(" IS NOT NULL ORDER BY ");
         writer.Write(layout.ScopeSequence);
         writer.Write(" DESC, ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" DESC, ");
         writer.Write(layout.Id);
         writer.Write(" DESC LIMIT 1");

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateCountHashedEntriesCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditScopeKey scope)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("SELECT COUNT(*) FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE ");

         WriteScopeFilter(ref writer, command, layout, scope);

         writer.Write(" AND ");
         writer.Write(layout.Hash);
         writer.Write(" IS NOT NULL");

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateCategoryPurgeCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      string category,
      long cutoffTicks,
      AuditScopeKey[] legalHolds)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("DELETE FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE LOWER(");
         writer.Write(layout.Category);
         writer.Write(") = @p_cat AND ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" < @p_cutoff");

         command.Parameters.Add(new NpgsqlParameter<string>("p_cat", category.ToLowerInvariant()));
         command.Parameters.Add(new NpgsqlParameter<long>("p_cutoff", cutoffTicks));

         AppendLegalHoldExclusions(ref writer, command, layout, legalHolds);

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateSeverityPurgeCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditSeverity severity,
      long cutoffTicks,
      string[] overriddenCategories,
      AuditScopeKey[] legalHolds)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("DELETE FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE ");
         writer.Write(layout.Severity);
         writer.Write(" = @p_sev AND ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" < @p_cutoff");

         command.Parameters.Add(new NpgsqlParameter<short>("p_sev", (short)severity));
         command.Parameters.Add(new NpgsqlParameter<long>("p_cutoff", cutoffTicks));

         if (overriddenCategories.Length > 0)
         {
            var normalizedCategories = new string[overriddenCategories.Length];

            for (var i = 0; i < overriddenCategories.Length; i++)
            {
               normalizedCategories[i] = overriddenCategories[i].ToLowerInvariant();
            }

            writer.Write(" AND NOT (LOWER(");
            writer.Write(layout.Category);
            writer.Write(") = ANY(@p_excluded_cats))");

            var param = new NpgsqlParameter<string[]>("p_excluded_cats", normalizedCategories)
            {
               NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text
            };

            command.Parameters.Add(param);
         }

         AppendLegalHoldExclusions(ref writer, command, layout, legalHolds);

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static void PopulateUndefinedSeverityPurgeCommand(
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      short[] definedSeverities,
      long cutoffTicks,
      string[] overriddenCategories,
      AuditScopeKey[] legalHolds)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write("DELETE FROM ");
         writer.Write(layout.QualifiedEntriesTable);
         writer.Write(" WHERE NOT (");
         writer.Write(layout.Severity);
         writer.Write(" = ANY(@p_defined_sevs)) AND ");
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" < @p_cutoff");

         var definedParam = new NpgsqlParameter<short[]>("p_defined_sevs", definedSeverities)
         {
            NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Smallint
         };

         command.Parameters.Add(definedParam);
         command.Parameters.Add(new NpgsqlParameter<long>("p_cutoff", cutoffTicks));

         if (overriddenCategories.Length > 0)
         {
            var normalizedCategories = new string[overriddenCategories.Length];

            for (var i = 0; i < overriddenCategories.Length; i++)
            {
               normalizedCategories[i] = overriddenCategories[i].ToLowerInvariant();
            }

            writer.Write(" AND NOT (LOWER(");
            writer.Write(layout.Category);
            writer.Write(") = ANY(@p_excluded_cats))");

            var param = new NpgsqlParameter<string[]>("p_excluded_cats", normalizedCategories)
            {
               NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text
            };

            command.Parameters.Add(param);
         }

         AppendLegalHoldExclusions(ref writer, command, layout, legalHolds);

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static bool WriteQueryFilters(
      ref BufferWriter<char> writer,
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditQuery query)
   {
      var hasWhere = false;

      if (!string.IsNullOrEmpty(query.ScopeType))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.ScopeType);
         writer.Write(" = @p_st");
         command.Parameters.Add(new NpgsqlParameter<string>("p_st", query.ScopeType));
      }

      if (!string.IsNullOrEmpty(query.ScopeId))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.ScopeId);
         writer.Write(" = @p_si");
         command.Parameters.Add(new NpgsqlParameter<string>("p_si", query.ScopeId));
      }

      if (!string.IsNullOrEmpty(query.ActorId))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.ActorId);
         writer.Write(" = @p_act");
         command.Parameters.Add(new NpgsqlParameter<string>("p_act", query.ActorId));
      }

      if (!string.IsNullOrEmpty(query.TargetId))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.TargetId);
         writer.Write(" = @p_tgt");
         command.Parameters.Add(new NpgsqlParameter<string>("p_tgt", query.TargetId));
      }

      if (!string.IsNullOrEmpty(query.SubjectId))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.SubjectId);
         writer.Write(" = @p_sub");
         command.Parameters.Add(new NpgsqlParameter<string>("p_sub", query.SubjectId));
      }

      if (!string.IsNullOrEmpty(query.Category))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.Category);
         writer.Write(" = @p_cat");
         command.Parameters.Add(new NpgsqlParameter<string>("p_cat", query.Category));
      }

      if (query.OperationId.HasValue)
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.OperationId);
         writer.Write(" = @p_op");
         command.Parameters.Add(new NpgsqlParameter<Guid>("p_op", query.OperationId.Value.Value));
      }

      if (query.MinSeverity.HasValue)
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.Severity);
         writer.Write(" >= @p_min_sev");
         command.Parameters.Add(new NpgsqlParameter<short>("p_min_sev", (short)query.MinSeverity.Value));
      }

      if (query.FromUtc.HasValue)
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" >= @p_from");
         command.Parameters.Add(new NpgsqlParameter<long>("p_from", query.FromUtc.Value.UtcTicks));
      }

      if (query.ToUtc.HasValue)
      {
         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.OccurredAtUtcTicks);
         writer.Write(" <= @p_to");
         command.Parameters.Add(new NpgsqlParameter<long>("p_to", query.ToUtc.Value.UtcTicks));
      }

      if (query.EventCodes is { Count: > 0 })
      {
         var codes = query.EventCodes as string[] ?? [.. query.EventCodes];

         WriteConditionPrefix(ref writer, ref hasWhere);
         writer.Write(layout.EventCode);
         writer.Write(" = ANY(@p_codes)");

         var param = new NpgsqlParameter<string[]>("p_codes", codes)
         {
            NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text
         };

         command.Parameters.Add(param);
      }

      if (!string.IsNullOrWhiteSpace(query.SearchText))
      {
         WriteConditionPrefix(ref writer, ref hasWhere);

         writer.Write("((");
         writer.Write(layout.Message);
         writer.Write(" IS NOT NULL AND STRPOS(LOWER(");
         writer.Write(layout.Message);
         writer.Write("), @p_search) > 0) OR STRPOS(LOWER(");
         writer.Write(layout.EventCode);
         writer.Write("), @p_search) > 0 OR STRPOS(LOWER(");
         writer.Write(layout.PayloadJson);
         writer.Write("), @p_search) > 0 OR (");
         writer.Write(layout.ExtraJson);
         writer.Write(" IS NOT NULL AND STRPOS(LOWER(");
         writer.Write(layout.ExtraJson);
         writer.Write("), @p_search) > 0))");

         command.Parameters.Add(new NpgsqlParameter<string>("p_search", query.SearchText.ToLowerInvariant()));
      }

      return hasWhere;
   }

   private static void WriteScopeFilter(
      ref BufferWriter<char> writer,
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditScopeKey scope)
   {
      if (scope.IsGlobal)
      {
         writer.Write(layout.ScopeId);
         writer.Write(" IS NULL");
         return;
      }

      if (string.IsNullOrEmpty(scope.ScopeType))
      {
         writer.Write(layout.ScopeType);
         writer.Write(" IS NULL AND ");
         writer.Write(layout.ScopeId);
         writer.Write(" = @p_si");

         command.Parameters.Add(new NpgsqlParameter<string>("p_si", scope.ScopeId!));
         return;
      }

      writer.Write(layout.ScopeType);
      writer.Write(" = @p_st AND ");
      writer.Write(layout.ScopeId);
      writer.Write(" = @p_si");

      command.Parameters.Add(new NpgsqlParameter<string>("p_st", scope.ScopeType));
      command.Parameters.Add(new NpgsqlParameter<string>("p_si", scope.ScopeId!));
   }

   private static void AppendLegalHoldExclusions(
      ref BufferWriter<char> writer,
      NpgsqlCommand command,
      PostgresAuditTableLayout layout,
      AuditScopeKey[] holds)
   {
      for (var i = 0; i < holds.Length; i++)
      {
         var hold = holds[i];

         if (hold.IsGlobal)
         {
            writer.Write(" AND ");
            writer.Write(layout.ScopeId);
            writer.Write(" IS NOT NULL");
            continue;
         }

         var idParamName = string.Create(CultureInfo.InvariantCulture, $"p_hold_si_{i}");

         if (string.IsNullOrEmpty(hold.ScopeType))
         {
            writer.Write(" AND (");
            writer.Write(layout.ScopeType);
            writer.Write(" IS NOT NULL OR ");
            writer.Write(layout.ScopeId);
            writer.Write(" IS DISTINCT FROM @");
            writer.Write(idParamName);
            writer.Add(')');

            command.Parameters.Add(new NpgsqlParameter<string>(idParamName, hold.ScopeId!));
         }
         else
         {
            var typeParamName = string.Create(CultureInfo.InvariantCulture, $"p_hold_st_{i}");

            writer.Write(" AND (");
            writer.Write(layout.ScopeType);
            writer.Write(" IS DISTINCT FROM @");
            writer.Write(typeParamName);
            writer.Write(" OR ");
            writer.Write(layout.ScopeId);
            writer.Write(" IS DISTINCT FROM @");
            writer.Write(idParamName);
            writer.Add(')');

            command.Parameters.Add(new NpgsqlParameter<string>(typeParamName, hold.ScopeType));
            command.Parameters.Add(new NpgsqlParameter<string>(idParamName, hold.ScopeId!));
         }
      }
   }

   private static void WriteConditionPrefix(ref BufferWriter<char> writer, ref bool hasWhere)
   {
      if (!hasWhere)
      {
         writer.Write(" WHERE ");
         hasWhere = true;
      }
      else
      {
         writer.Write(" AND ");
      }
   }
}
