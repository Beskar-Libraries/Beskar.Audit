using System.Data;
using System.Data.Common;
using System.Globalization;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Memory.Writers;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;

namespace Beskar.Audit.EntityFrameworkCore.Bulk;

/// <summary>
/// Provider-agnostic high-throughput multi-row parameterized <c>INSERT INTO ... VALUES (...), (...)</c> bulk inserter
/// compatible with SQLite, PostgreSQL, SQL Server, MySQL, and MariaDB.
/// </summary>
public sealed class ParameterizedSqlBulkInserter : IEfCoreAuditBulkInserter
{
   private const int EntryColumnCount = 22;
   private const int OutboxColumnCount = 9;
   private const int MaxValuesRowsPerStatement = 1000;

   private const int CachedParameterNameCount = 1024;
   private const int SqlStackCharThreshold = 1024;

   private static readonly string[] EntryPropertyNames =
   [
      nameof(AuditEntryEntity.Id),
      nameof(AuditEntryEntity.OccurredAtUtcTicks),
      nameof(AuditEntryEntity.ScopeSequence),
      nameof(AuditEntryEntity.EventCode),
      nameof(AuditEntryEntity.EventVersion),
      nameof(AuditEntryEntity.Category),
      nameof(AuditEntryEntity.Severity),
      nameof(AuditEntryEntity.ScopeType),
      nameof(AuditEntryEntity.ScopeId),
      nameof(AuditEntryEntity.ActorId),
      nameof(AuditEntryEntity.TargetId),
      nameof(AuditEntryEntity.SubjectId),
      nameof(AuditEntryEntity.Message),
      nameof(AuditEntryEntity.PayloadJson),
      nameof(AuditEntryEntity.ExtraJson),
      nameof(AuditEntryEntity.TraceId),
      nameof(AuditEntryEntity.CorrelationId),
      nameof(AuditEntryEntity.OperationId),
      nameof(AuditEntryEntity.ClientIp),
      nameof(AuditEntryEntity.UserAgent),
      nameof(AuditEntryEntity.PreviousHash),
      nameof(AuditEntryEntity.Hash)
   ];

   private static readonly string[] OutboxPropertyNames =
   [
      nameof(AuditOutboxEntity.Id),
      nameof(AuditOutboxEntity.AuditEntryId),
      nameof(AuditOutboxEntity.PayloadLineJson),
      nameof(AuditOutboxEntity.CreatedAtUtcTicks),
      nameof(AuditOutboxEntity.NextAttemptAtUtcTicks),
      nameof(AuditOutboxEntity.AttemptCount),
      nameof(AuditOutboxEntity.LastError),
      nameof(AuditOutboxEntity.ProcessedAtUtcTicks),
      nameof(AuditOutboxEntity.DeadLettered)
   ];

   private static readonly string[] CachedParameterNames = CreateCachedParameterNames();

   /// <summary>Shared default instance configured with 900 parameters per statement.</summary>
   public static ParameterizedSqlBulkInserter Instance { get; } = new();

   /// <summary>
   /// Maximum SQL parameters emitted per chunked multi-row <c>INSERT</c> statement.
   /// Default <c>900</c> stays safely below SQLite (999/32766), SQL Server (2100), and PostgreSQL (65535) limits.
   /// </summary>
   public int MaxParametersPerStatement { get; }

   /// <summary>Creates a new <see cref="ParameterizedSqlBulkInserter"/> with an optional per-statement parameter cap.</summary>
   public ParameterizedSqlBulkInserter(int maxParametersPerStatement = 900)
   {
      MaxParametersPerStatement = Math.Max(EntryColumnCount, maxParametersPerStatement);
   }

   /// <inheritdoc />
   public async ValueTask BulkInsertAsync(
      DbContext db,
      IReadOnlyList<AuditEntryEntity> entries,
      IReadOnlyList<AuditOutboxEntity>? outboxRows,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(db);
      ArgumentNullException.ThrowIfNull(entries);

      var hasEntries = entries.Count > 0;
      var hasOutbox = outboxRows is { Count: > 0 };

      if (!hasEntries && !hasOutbox)
      {
         return;
      }

      if (!db.Database.IsRelational())
      {
         if (hasEntries)
         {
            db.Set<AuditEntryEntity>().AddRange(entries);
         }

         if (hasOutbox)
         {
            db.Set<AuditOutboxEntity>().AddRange(outboxRows!);
         }

         return;
      }

      var sql = db.GetService<ISqlGenerationHelper>();
      var connection = db.Database.GetDbConnection();
      var openedHere = connection.State != ConnectionState.Open;

      if (openedHere)
      {
         await db.Database.OpenConnectionAsync(ct).ConfigureAwait(false);
      }

      try
      {
         var transaction = db.Database.CurrentTransaction?.GetDbTransaction();

         if (hasEntries)
         {
            await BulkInsertEntriesCoreAsync(db, sql, connection, transaction, entries, ct).ConfigureAwait(false);
         }

         if (hasOutbox)
         {
            await BulkInsertOutboxCoreAsync(db, sql, connection, transaction, outboxRows!, ct).ConfigureAwait(false);
         }
      }
      finally
      {
         if (openedHere)
         {
            await db.Database.CloseConnectionAsync().ConfigureAwait(false);
         }
      }
   }

   private async ValueTask BulkInsertEntriesCoreAsync(
      DbContext db,
      ISqlGenerationHelper sql,
      DbConnection connection,
      DbTransaction? transaction,
      IReadOnlyList<AuditEntryEntity> entries,
      CancellationToken ct)
   {
      var mapping = EfCoreBulkTableMapping.Resolve(db, sql, typeof(AuditEntryEntity), EntryPropertyNames);
      var typeMappings = ResolveTypeMappings(db, typeof(AuditEntryEntity), EntryPropertyNames);
      var rowsPerChunk = Math.Min(MaxValuesRowsPerStatement, Math.Max(1, MaxParametersPerStatement / EntryColumnCount));
      var commandTimeout = db.Database.GetCommandTimeout();

      for (var offset = 0; offset < entries.Count; offset += rowsPerChunk)
      {
         var chunkLength = Math.Min(rowsPerChunk, entries.Count - offset);

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;

         if (commandTimeout.HasValue)
         {
            command.CommandTimeout = commandTimeout.Value;
         }

         PopulateEntriesCommand(command, sql, mapping, typeMappings, entries, offset, chunkLength);

         await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }
   }

   private async ValueTask BulkInsertOutboxCoreAsync(
      DbContext db,
      ISqlGenerationHelper sql,
      DbConnection connection,
      DbTransaction? transaction,
      IReadOnlyList<AuditOutboxEntity> outboxRows,
      CancellationToken ct)
   {
      var mapping = EfCoreBulkTableMapping.Resolve(db, sql, typeof(AuditOutboxEntity), OutboxPropertyNames);
      var typeMappings = ResolveTypeMappings(db, typeof(AuditOutboxEntity), OutboxPropertyNames);
      var rowsPerChunk = Math.Min(MaxValuesRowsPerStatement, Math.Max(1, MaxParametersPerStatement / OutboxColumnCount));
      var commandTimeout = db.Database.GetCommandTimeout();

      for (var offset = 0; offset < outboxRows.Count; offset += rowsPerChunk)
      {
         var chunkLength = Math.Min(rowsPerChunk, outboxRows.Count - offset);

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;

         if (commandTimeout.HasValue)
         {
            command.CommandTimeout = commandTimeout.Value;
         }

         PopulateOutboxCommand(command, sql, mapping, typeMappings, outboxRows, offset, chunkLength);

         await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }
   }

   private static void PopulateEntriesCommand(
      DbCommand command,
      ISqlGenerationHelper sql,
      in EfCoreBulkTableMapping mapping,
      RelationalTypeMapping?[] typeMappings,
      IReadOnlyList<AuditEntryEntity> entries,
      int offset,
      int chunkLength)
   {
      var writer = new BufferWriter<char>(stackalloc char[SqlStackCharThreshold]);

      try
      {
         WriteInsertHeader(ref writer, mapping);

         var parameterIndex = 0;

         for (var row = 0; row < chunkLength; row++)
         {
            if (row > 0)
            {
               writer.Add(',');
            }

            writer.Add('(');

            var entity = entries[offset + row];

            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Id, typeMappings[0], isFirst: true);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.OccurredAtUtcTicks, typeMappings[1]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeSequence, typeMappings[2]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.EventCode, typeMappings[3]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.EventVersion, typeMappings[4]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Category, typeMappings[5]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Severity, typeMappings[6]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeType, typeMappings[7]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeId, typeMappings[8]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ActorId, typeMappings[9]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.TargetId, typeMappings[10]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.SubjectId, typeMappings[11]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Message, typeMappings[12]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PayloadJson, typeMappings[13]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ExtraJson, typeMappings[14]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.TraceId, typeMappings[15]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.CorrelationId, typeMappings[16]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.OperationId, typeMappings[17]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ClientIp, typeMappings[18]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.UserAgent, typeMappings[19]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PreviousHash, typeMappings[20]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Hash, typeMappings[21]);

            writer.Add(')');
         }

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void PopulateOutboxCommand(
      DbCommand command,
      ISqlGenerationHelper sql,
      in EfCoreBulkTableMapping mapping,
      RelationalTypeMapping?[] typeMappings,
      IReadOnlyList<AuditOutboxEntity> outboxRows,
      int offset,
      int chunkLength)
   {
      var writer = new BufferWriter<char>(stackalloc char[SqlStackCharThreshold]);

      try
      {
         WriteInsertHeader(ref writer, mapping);

         var parameterIndex = 0;

         for (var row = 0; row < chunkLength; row++)
         {
            if (row > 0)
            {
               writer.Add(',');
            }

            writer.Add('(');

            var entity = outboxRows[offset + row];

            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Id, typeMappings[0], isFirst: true);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.AuditEntryId, typeMappings[1]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PayloadLineJson, typeMappings[2]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.CreatedAtUtcTicks, typeMappings[3]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.NextAttemptAtUtcTicks, typeMappings[4]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.AttemptCount, typeMappings[5]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.LastError, typeMappings[6]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ProcessedAtUtcTicks, typeMappings[7]);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.DeadLettered, typeMappings[8]);

            writer.Add(')');
         }

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static RelationalTypeMapping?[] ResolveTypeMappings(
      DbContext db,
      Type clrType,
      ReadOnlySpan<string> propertyNames)
   {
      var entityType = db.Model.FindEntityType(clrType);
      var mappings = new RelationalTypeMapping?[propertyNames.Length];

      if (entityType is null)
      {
         return mappings;
      }

      for (var i = 0; i < propertyNames.Length; i++)
      {
         mappings[i] = entityType.FindProperty(propertyNames[i])?.FindRelationalTypeMapping();
      }

      return mappings;
   }

   private static void WriteInsertHeader(ref BufferWriter<char> writer, in EfCoreBulkTableMapping mapping)
   {
      writer.Write("INSERT INTO ");
      writer.Write(mapping.QualifiedTableName);
      writer.Write(" (");
      writer.Write(mapping.DelimitedColumnList);
      writer.Write(") VALUES ");
   }

   private static void AppendParameter(
      DbCommand command,
      ISqlGenerationHelper sql,
      ref BufferWriter<char> writer,
      ref int parameterIndex,
      object? value,
      RelationalTypeMapping? typeMapping,
      bool isFirst = false)
   {
      if (!isFirst)
      {
         writer.Add(',');
      }

      var rawName = GetRawParameterName(parameterIndex++);
      var placeholder = sql.GenerateParameterNamePlaceholder(rawName);

      writer.Write(placeholder);

      var parameterName = sql.GenerateParameterName(rawName);
      DbParameter parameter;

      if (typeMapping is not null)
      {
         parameter = typeMapping.CreateParameter(command, parameterName, value);
      }
      else
      {
         parameter = command.CreateParameter();
         parameter.ParameterName = parameterName;
         parameter.Value = value ?? DBNull.Value;
      }

      command.Parameters.Add(parameter);
   }

   private static string GetRawParameterName(int index)
   {
      return (uint)index < (uint)CachedParameterNames.Length
         ? CachedParameterNames[index]
         : string.Create(CultureInfo.InvariantCulture, $"p{index}");
   }

   private static string[] CreateCachedParameterNames()
   {
      var names = new string[CachedParameterNameCount];

      for (var i = 0; i < names.Length; i++)
      {
         names[i] = string.Create(CultureInfo.InvariantCulture, $"p{i}");
      }

      return names;
   }
}
