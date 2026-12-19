using System.Globalization;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Memory.Writers;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Schema;

/// <summary>
/// Generates and executes PostgreSQL DDL for Beskar.Audit tables, indexes, signed checkpoint tables,
/// and monthly <c>PARTITION BY RANGE</c> tables enabling O(1) <c>DROP TABLE</c> retention purging.
/// </summary>
public static class PostgresAuditSchemaSql
{
   private const int StackCharThreshold = 2048;

   /// <summary>
   /// Builds <c>CREATE TABLE IF NOT EXISTS</c> and index DDL for a standard (unpartitioned) audit entries table.
   /// </summary>
   public static string BuildEntriesTableSql(PostgresAuditSchemaOptions? options = null)
   {
      var resolved = options ?? new PostgresAuditSchemaOptions();
      var layout = new PostgresAuditTableLayout(resolved);
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteEntriesTableColumns(ref writer, layout, partitioned: false);
         writer.Add('\n');
         WriteEntriesIndexes(ref writer, resolved, layout);

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>
   /// Builds <c>CREATE TABLE IF NOT EXISTS ... PARTITION BY RANGE</c> and index DDL for a range-partitioned
   /// audit entries table supporting 100M+ rows with hot indexes and instant monthly partition drops.
   /// </summary>
   public static string BuildPartitionedParentTableSql(PostgresAuditSchemaOptions? options = null)
   {
      var resolved = options ?? new PostgresAuditSchemaOptions();
      var layout = new PostgresAuditTableLayout(resolved);
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteEntriesTableColumns(ref writer, layout, partitioned: true);
         writer.Add('\n');
         WriteEntriesIndexes(ref writer, resolved, layout);

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Builds <c>CREATE TABLE IF NOT EXISTS</c> and index DDL for the signed checkpoints table.</summary>
   public static string BuildCheckpointsTableSql(PostgresAuditSchemaOptions? options = null)
   {
      var resolved = options ?? new PostgresAuditSchemaOptions();
      var layout = new PostgresAuditTableLayout(resolved);
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteLine(ref writer, $"CREATE TABLE IF NOT EXISTS {layout.QualifiedCheckpointsTable} (");
         WriteLine(ref writer, $"   {layout.Id} uuid NOT NULL PRIMARY KEY,");
         WriteLine(ref writer, $"   {layout.ScopeType} varchar(64) NOT NULL,");
         WriteLine(ref writer, $"   {layout.ScopeId} varchar(128) NOT NULL,");
         WriteLine(ref writer, $"   {layout.UpToSequence} bigint NOT NULL,");
         WriteLine(ref writer, $"   {layout.HeadHash} varchar(64) NOT NULL,");
         WriteLine(ref writer, $"   {layout.SignedAtUtcTicks} bigint NOT NULL,");
         WriteLine(ref writer, $"   {layout.KeyId} varchar(128) NOT NULL,");
         WriteLine(ref writer, $"   {layout.Algorithm} varchar(32) NOT NULL,");
         WriteLine(ref writer, $"   {layout.SignatureBase64} varchar(512) NOT NULL");
         WriteLine(ref writer, ");");
         writer.Add('\n');

         var indexName = PostgresIdentifierFormatter.QuoteIdentifier(
            $"IX_{resolved.CheckpointsTableName}_Scope_Seq".AsSpan());

         WriteLine(
            ref writer,
            $"CREATE INDEX IF NOT EXISTS {indexName} ON {layout.QualifiedCheckpointsTable} ({layout.ScopeType}, {layout.ScopeId}, {layout.UpToSequence});");

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Returns the canonical monthly child partition name for a given year and month.</summary>
   public static string GetMonthlyPartitionName(string parentTableName, int year, int month)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(parentTableName);
      ArgumentOutOfRangeException.ThrowIfLessThan(year, 1);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(year, 9999);
      ArgumentOutOfRangeException.ThrowIfLessThan(month, 1);
      ArgumentOutOfRangeException.ThrowIfGreaterThan(month, 12);

      return string.Create(CultureInfo.InvariantCulture, $"{parentTableName}_{year:D4}_{month:D2}");
   }

   /// <summary>Builds idempotent DDL creating a single monthly child partition.</summary>
   public static string BuildCreateMonthlyPartitionSql(
      int year,
      int month,
      string parentTableName = "AuditLogs",
      string? schema = null)
   {
      var partitionName = GetMonthlyPartitionName(parentTableName, year, month);
      var start = new DateTimeOffset(year, month, 1, 0, 0, 0, TimeSpan.Zero);

      var parentQualified = PostgresIdentifierFormatter.QualifyTable(parentTableName, schema);
      var partitionQualified = PostgresIdentifierFormatter.QualifyTable(partitionName, schema);

      if (year == 9999 && month == 12)
      {
         return string.Create(
            CultureInfo.InvariantCulture,
            $"CREATE TABLE IF NOT EXISTS {partitionQualified} PARTITION OF {parentQualified} FOR VALUES FROM ({start.UtcTicks}) TO (MAXVALUE);");
      }

      var end = start.AddMonths(1);

      return string.Create(
         CultureInfo.InvariantCulture,
         $"CREATE TABLE IF NOT EXISTS {partitionQualified} PARTITION OF {parentQualified} FOR VALUES FROM ({start.UtcTicks}) TO ({end.UtcTicks});");
   }

   /// <summary>Builds DDL dropping a monthly child partition in O(1) with zero VACUUM overhead.</summary>
   public static string BuildDropMonthlyPartitionSql(
      int year,
      int month,
      string parentTableName = "AuditLogs",
      string? schema = null)
   {
      var partitionName = GetMonthlyPartitionName(parentTableName, year, month);
      var partitionQualified = PostgresIdentifierFormatter.QualifyTable(partitionName, schema);

      return $"DROP TABLE IF EXISTS {partitionQualified};";
   }

   /// <summary>
   /// Executes idempotent schema DDL ensuring the entries table (optionally partitioned) and checkpoints table exist.
   /// </summary>
   public static async ValueTask EnsureSchemaAsync(
      NpgsqlDataSource dataSource,
      PostgresAuditSchemaOptions? options = null,
      bool partitioned = false,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(dataSource);

      var resolved = options ?? new PostgresAuditSchemaOptions();
      var entriesSql = partitioned
         ? BuildPartitionedParentTableSql(resolved)
         : BuildEntriesTableSql(resolved);

      var checkpointsSql = BuildCheckpointsTableSql(resolved);

      await using var connection = await dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);

      if (!string.IsNullOrWhiteSpace(resolved.Schema)
         && !string.Equals(resolved.Schema, "public", StringComparison.OrdinalIgnoreCase))
      {
         var quotedSchema = PostgresIdentifierFormatter.QuoteIdentifier(resolved.Schema.AsSpan());
         await using var schemaCommand = new NpgsqlCommand($"CREATE SCHEMA IF NOT EXISTS {quotedSchema};", connection);
         await schemaCommand.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await using (var entriesCommand = new NpgsqlCommand(entriesSql, connection))
      {
         await entriesCommand.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await using (var checkpointsCommand = new NpgsqlCommand(checkpointsSql, connection))
      {
         await checkpointsCommand.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }
   }

   /// <summary>
   /// Ensures <paramref name="monthsCount"/> consecutive monthly child partitions exist starting at <paramref name="startMonthUtc"/>.
   /// </summary>
   public static async ValueTask EnsureMonthlyPartitionsAsync(
      NpgsqlDataSource dataSource,
      DateTimeOffset startMonthUtc,
      int monthsCount,
      string parentTableName = "AuditLogs",
      string? schema = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(dataSource);

      if (monthsCount <= 0)
      {
         return;
      }

      var utcStart = startMonthUtc.UtcDateTime;
      var cursor = new DateTimeOffset(utcStart.Year, utcStart.Month, 1, 0, 0, 0, TimeSpan.Zero);

      await using var connection = await dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);

      for (var i = 0; i < monthsCount; i++)
      {
         var month = cursor.AddMonths(i);
         var sql = BuildCreateMonthlyPartitionSql(month.Year, month.Month, parentTableName, schema);

         await using var command = new NpgsqlCommand(sql, connection);
         await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }
   }

   private static void WriteEntriesTableColumns(
      ref BufferWriter<char> writer,
      PostgresAuditTableLayout layout,
      bool partitioned)
   {
      WriteLine(ref writer, $"CREATE TABLE IF NOT EXISTS {layout.QualifiedEntriesTable} (");
      WriteLine(ref writer, $"   {layout.Id} uuid NOT NULL,");
      WriteLine(ref writer, $"   {layout.OccurredAtUtcTicks} bigint NOT NULL,");
      WriteLine(ref writer, $"   {layout.ScopeSequence} bigint NOT NULL DEFAULT 0,");
      WriteLine(ref writer, $"   {layout.EventCode} varchar(128) NOT NULL,");
      WriteLine(ref writer, $"   {layout.EventVersion} integer NOT NULL,");
      WriteLine(ref writer, $"   {layout.Category} varchar(64) NOT NULL,");
      WriteLine(ref writer, $"   {layout.Severity} smallint NOT NULL,");
      WriteLine(ref writer, $"   {layout.ScopeType} varchar(64) NULL,");
      WriteLine(ref writer, $"   {layout.ScopeId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.ActorId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.TargetId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.SubjectId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.Message} varchar(1024) NULL,");
      WriteLine(ref writer, $"   {layout.PayloadJson} text NOT NULL,");
      WriteLine(ref writer, $"   {layout.ExtraJson} text NULL,");
      WriteLine(ref writer, $"   {layout.TraceId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.CorrelationId} varchar(128) NULL,");
      WriteLine(ref writer, $"   {layout.OperationId} uuid NULL,");
      WriteLine(ref writer, $"   {layout.ClientIp} varchar(64) NULL,");
      WriteLine(ref writer, $"   {layout.UserAgent} varchar(512) NULL,");
      WriteLine(ref writer, $"   {layout.PreviousHash} varchar(64) NULL,");
      WriteLine(ref writer, $"   {layout.Hash} varchar(64) NULL,");

      if (partitioned)
      {
         WriteLine(ref writer, $"   PRIMARY KEY ({layout.OccurredAtUtcTicks}, {layout.Id})");
         WriteLine(ref writer, $") PARTITION BY RANGE ({layout.OccurredAtUtcTicks});");
      }
      else
      {
         WriteLine(ref writer, $"   PRIMARY KEY ({layout.Id})");
         WriteLine(ref writer, ");");
      }
   }

   private static void WriteEntriesIndexes(
      ref BufferWriter<char> writer,
      PostgresAuditSchemaOptions options,
      PostgresAuditTableLayout layout)
   {
      var tableName = options.EntriesTableName;
      var qualified = layout.QualifiedEntriesTable;

      WriteIndex(ref writer, $"IX_{tableName}_Scope_Time", qualified, $"{layout.ScopeType}, {layout.ScopeId}, {layout.OccurredAtUtcTicks}");

      if (options.IndexProfile is PostgresAuditIndexProfile.Full or PostgresAuditIndexProfile.HighThroughput)
      {
         WriteIndex(ref writer, $"IX_{tableName}_Scope_Seq", qualified, $"{layout.ScopeType}, {layout.ScopeId}, {layout.ScopeSequence}");
      }

      if (options.IndexProfile == PostgresAuditIndexProfile.Full)
      {
         WriteIndex(ref writer, $"IX_{tableName}_Actor_Time", qualified, $"{layout.ActorId}, {layout.OccurredAtUtcTicks}");
         WriteIndex(ref writer, $"IX_{tableName}_Target_Time", qualified, $"{layout.TargetId}, {layout.OccurredAtUtcTicks}");
         WriteIndex(ref writer, $"IX_{tableName}_Operation_Time", qualified, $"{layout.OperationId}, {layout.OccurredAtUtcTicks}");
         WriteIndex(ref writer, $"IX_{tableName}_EventCode_Time", qualified, $"{layout.EventCode}, {layout.OccurredAtUtcTicks}");
         WriteIndex(ref writer, $"IX_{tableName}_Severity_Time", qualified, $"{layout.Severity}, {layout.OccurredAtUtcTicks}");
         WriteIndex(ref writer, $"IX_{tableName}_Time", qualified, layout.OccurredAtUtcTicks);
      }
   }

   private static void WriteIndex(
      ref BufferWriter<char> writer,
      string rawIndexName,
      string qualifiedTable,
      string columnExpression)
   {
      var quotedIndexName = PostgresIdentifierFormatter.QuoteIdentifier(rawIndexName.AsSpan());
      WriteLine(ref writer, $"CREATE INDEX IF NOT EXISTS {quotedIndexName} ON {qualifiedTable} ({columnExpression});");
   }

   private static void WriteLine(ref BufferWriter<char> writer, ReadOnlySpan<char> text)
   {
      writer.Write(text);
      writer.Add('\n');
   }
}
