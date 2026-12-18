using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;
using NpgsqlTypes;

namespace Beskar.Audit.PostgreSql.Stores;

/// <summary>
/// Ultra-high-throughput native PostgreSQL <see cref="IAuditSink"/> streaming <see cref="AuditRecord"/> batches
/// directly via binary <c>COPY ... FROM STDIN (FORMAT BINARY)</c> over <see cref="NpgsqlDataSource"/>
/// with zero ORM overhead and full NativeAOT compatibility.
/// </summary>
public sealed class PostgresCopyAuditSink : IAuditSink
{
   private readonly NpgsqlDataSource _dataSource;
   private readonly PostgresAuditTableLayout _layout;

   /// <summary>Precomputed binary <c>COPY</c> SQL statement executed for every batch.</summary>
   public string CopyCommand => _layout.EntryCopyCommand;

   /// <summary>Creates a binary <c>COPY</c> sink backed by <paramref name="dataSource"/> and optional schema options.</summary>
   public PostgresCopyAuditSink(
      NpgsqlDataSource dataSource,
      PostgresAuditSchemaOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(dataSource);

      _dataSource = dataSource;
      _layout = new PostgresAuditTableLayout(options);
   }

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      return WriteBatchAsync([record], ct);
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var writer = await connection.BeginBinaryImportAsync(_layout.EntryCopyCommand, ct).ConfigureAwait(false);

      for (var i = 0; i < records.Count; i++)
      {
         var record = records[i];

         await writer.StartRowAsync(ct).ConfigureAwait(false);

         await writer.WriteAsync(record.Id.Value, NpgsqlDbType.Uuid, ct).ConfigureAwait(false);
         await writer.WriteAsync(record.OccurredAtUtc.UtcTicks, NpgsqlDbType.Bigint, ct).ConfigureAwait(false);
         await writer.WriteAsync(record.ScopeSequence.Value, NpgsqlDbType.Bigint, ct).ConfigureAwait(false);
         await writer.WriteAsync(record.EventCode, NpgsqlDbType.Text, ct).ConfigureAwait(false);
         await writer.WriteAsync(record.EventVersion, NpgsqlDbType.Integer, ct).ConfigureAwait(false);
         await writer.WriteAsync(record.Category, NpgsqlDbType.Text, ct).ConfigureAwait(false);
         await writer.WriteAsync((short)record.Severity, NpgsqlDbType.Smallint, ct).ConfigureAwait(false);

         await WriteNullableTextAsync(writer, record.ScopeType, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.ScopeId, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.ActorId, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.TargetId, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.SubjectId, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.Message, ct).ConfigureAwait(false);

         await writer.WriteAsync(record.PayloadJson, NpgsqlDbType.Text, ct).ConfigureAwait(false);

         await WriteNullableTextAsync(writer, record.ExtraJson, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.TraceId, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.CorrelationId, ct).ConfigureAwait(false);
         await WriteNullableUuidAsync(writer, record.OperationId?.Value, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.ClientIp, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.UserAgent, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.PreviousHash.IsEmpty ? null : record.PreviousHash.Value, ct).ConfigureAwait(false);
         await WriteNullableTextAsync(writer, record.Hash.IsEmpty ? null : record.Hash.Value, ct).ConfigureAwait(false);
      }

      await writer.CompleteAsync(ct).ConfigureAwait(false);
   }

   private static async ValueTask WriteNullableTextAsync(
      NpgsqlBinaryImporter writer,
      string? value,
      CancellationToken ct)
   {
      if (value is not null)
      {
         await writer.WriteAsync(value, NpgsqlDbType.Text, ct).ConfigureAwait(false);
      }
      else
      {
         await writer.WriteNullAsync(ct).ConfigureAwait(false);
      }
   }

   private static async ValueTask WriteNullableUuidAsync(
      NpgsqlBinaryImporter writer,
      Guid? value,
      CancellationToken ct)
   {
      if (value.HasValue)
      {
         await writer.WriteAsync(value.Value, NpgsqlDbType.Uuid, ct).ConfigureAwait(false);
      }
      else
      {
         await writer.WriteNullAsync(ct).ConfigureAwait(false);
      }
   }
}
