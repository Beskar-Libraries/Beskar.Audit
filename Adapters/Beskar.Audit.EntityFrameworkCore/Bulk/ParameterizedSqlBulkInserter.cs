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
      var rowsPerChunk = Math.Max(1, MaxParametersPerStatement / EntryColumnCount);

      for (var offset = 0; offset < entries.Count; offset += rowsPerChunk)
      {
         var chunkLength = Math.Min(rowsPerChunk, entries.Count - offset);

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;

         PopulateEntriesCommand(command, sql, mapping, entries, offset, chunkLength);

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
      var rowsPerChunk = Math.Max(1, MaxParametersPerStatement / OutboxColumnCount);

      for (var offset = 0; offset < outboxRows.Count; offset += rowsPerChunk)
      {
         var chunkLength = Math.Min(rowsPerChunk, outboxRows.Count - offset);

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;

         PopulateOutboxCommand(command, sql, mapping, outboxRows, offset, chunkLength);

         await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }
   }

   private static void PopulateEntriesCommand(
      DbCommand command,
      ISqlGenerationHelper sql,
      in EfCoreBulkTableMapping mapping,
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

            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Id, isFirst: true);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.OccurredAtUtcTicks);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeSequence);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.EventCode);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.EventVersion);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Category);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Severity);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeType);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ScopeId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ActorId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.TargetId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.SubjectId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Message);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PayloadJson);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ExtraJson);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.TraceId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.CorrelationId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.OperationId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ClientIp);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.UserAgent);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PreviousHash);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Hash);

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

            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.Id, isFirst: true);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.AuditEntryId);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.PayloadLineJson);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.CreatedAtUtcTicks);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.NextAttemptAtUtcTicks);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.AttemptCount);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.LastError);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.ProcessedAtUtcTicks);
            AppendParameter(command, sql, ref writer, ref parameterIndex, entity.DeadLettered);

            writer.Add(')');
         }

         command.CommandText = writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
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
      bool isFirst = false)
   {
      if (!isFirst)
      {
         writer.Add(',');
      }

      var rawName = GetRawParameterName(parameterIndex++);
      var placeholder = sql.GenerateParameterNamePlaceholder(rawName);

      writer.Write(placeholder);

      var parameter = command.CreateParameter();
      parameter.ParameterName = sql.GenerateParameterName(rawName);
      parameter.Value = value ?? DBNull.Value;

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
