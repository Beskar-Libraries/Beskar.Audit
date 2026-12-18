using Beskar.Memory.Writers;

namespace Beskar.Audit.PostgreSql.Schema;

/// <summary>
/// Precomputed, quoted PostgreSQL table and column identifiers plus the binary <c>COPY</c> command
/// derived from <see cref="PostgresAuditSchemaOptions"/>.
/// </summary>
public sealed class PostgresAuditTableLayout
{
   private const int StackCharThreshold = 512;

   /// <summary>Qualified entries table identifier (for example, <c>"public"."AuditLogs"</c>).</summary>
   public string QualifiedEntriesTable { get; }

   /// <summary>Qualified checkpoints table identifier (for example, <c>"public"."AuditCheckpoints"</c>).</summary>
   public string QualifiedCheckpointsTable { get; }

   /// <summary>Comma-separated quoted column list covering all 22 entry columns in canonical order.</summary>
   public string EntryColumnList { get; }

   /// <summary>Prebuilt <c>COPY ... FROM STDIN (FORMAT BINARY)</c> statement for high-throughput entry ingestion.</summary>
   public string EntryCopyCommand { get; }

   /// <summary>Comma-separated quoted column list covering all 9 checkpoint columns in canonical order.</summary>
   public string CheckpointColumnList { get; }

   /// <summary>Quoted <c>Id</c> column identifier.</summary>
   public string Id { get; }

   /// <summary>Quoted <c>OccurredAtUtcTicks</c> column identifier.</summary>
   public string OccurredAtUtcTicks { get; }

   /// <summary>Quoted <c>ScopeSequence</c> column identifier.</summary>
   public string ScopeSequence { get; }

   /// <summary>Quoted <c>EventCode</c> column identifier.</summary>
   public string EventCode { get; }

   /// <summary>Quoted <c>EventVersion</c> column identifier.</summary>
   public string EventVersion { get; }

   /// <summary>Quoted <c>Category</c> column identifier.</summary>
   public string Category { get; }

   /// <summary>Quoted <c>Severity</c> column identifier.</summary>
   public string Severity { get; }

   /// <summary>Quoted <c>ScopeType</c> column identifier.</summary>
   public string ScopeType { get; }

   /// <summary>Quoted <c>ScopeId</c> column identifier.</summary>
   public string ScopeId { get; }

   /// <summary>Quoted <c>ActorId</c> column identifier.</summary>
   public string ActorId { get; }

   /// <summary>Quoted <c>TargetId</c> column identifier.</summary>
   public string TargetId { get; }

   /// <summary>Quoted <c>SubjectId</c> column identifier.</summary>
   public string SubjectId { get; }

   /// <summary>Quoted <c>Message</c> column identifier.</summary>
   public string Message { get; }

   /// <summary>Quoted <c>PayloadJson</c> column identifier.</summary>
   public string PayloadJson { get; }

   /// <summary>Quoted <c>ExtraJson</c> column identifier.</summary>
   public string ExtraJson { get; }

   /// <summary>Quoted <c>TraceId</c> column identifier.</summary>
   public string TraceId { get; }

   /// <summary>Quoted <c>CorrelationId</c> column identifier.</summary>
   public string CorrelationId { get; }

   /// <summary>Quoted <c>OperationId</c> column identifier.</summary>
   public string OperationId { get; }

   /// <summary>Quoted <c>ClientIp</c> column identifier.</summary>
   public string ClientIp { get; }

   /// <summary>Quoted <c>UserAgent</c> column identifier.</summary>
   public string UserAgent { get; }

   /// <summary>Quoted <c>PreviousHash</c> column identifier.</summary>
   public string PreviousHash { get; }

   /// <summary>Quoted <c>Hash</c> column identifier.</summary>
   public string Hash { get; }

   /// <summary>Quoted checkpoint <c>UpToSequence</c> column identifier.</summary>
   public string UpToSequence { get; }

   /// <summary>Quoted checkpoint <c>HeadHash</c> column identifier.</summary>
   public string HeadHash { get; }

   /// <summary>Quoted checkpoint <c>SignedAtUtcTicks</c> column identifier.</summary>
   public string SignedAtUtcTicks { get; }

   /// <summary>Quoted checkpoint <c>KeyId</c> column identifier.</summary>
   public string KeyId { get; }

   /// <summary>Quoted checkpoint <c>Algorithm</c> column identifier.</summary>
   public string Algorithm { get; }

   /// <summary>Quoted checkpoint <c>SignatureBase64</c> column identifier.</summary>
   public string SignatureBase64 { get; }

   /// <summary>Builds an immutable table and column layout from <paramref name="options"/>.</summary>
   public PostgresAuditTableLayout(PostgresAuditSchemaOptions? options = null)
   {
      var resolved = options ?? new PostgresAuditSchemaOptions();
      var snake = resolved.UseSnakeCaseColumnNames;

      QualifiedEntriesTable = PostgresIdentifierFormatter.QualifyTable(resolved.EntriesTableName, resolved.Schema);
      QualifiedCheckpointsTable = PostgresIdentifierFormatter.QualifyTable(resolved.CheckpointsTableName, resolved.Schema);

      Id = PostgresIdentifierFormatter.FormatColumn("Id", snake);
      OccurredAtUtcTicks = PostgresIdentifierFormatter.FormatColumn("OccurredAtUtcTicks", snake);
      ScopeSequence = PostgresIdentifierFormatter.FormatColumn("ScopeSequence", snake);
      EventCode = PostgresIdentifierFormatter.FormatColumn("EventCode", snake);
      EventVersion = PostgresIdentifierFormatter.FormatColumn("EventVersion", snake);
      Category = PostgresIdentifierFormatter.FormatColumn("Category", snake);
      Severity = PostgresIdentifierFormatter.FormatColumn("Severity", snake);
      ScopeType = PostgresIdentifierFormatter.FormatColumn("ScopeType", snake);
      ScopeId = PostgresIdentifierFormatter.FormatColumn("ScopeId", snake);
      ActorId = PostgresIdentifierFormatter.FormatColumn("ActorId", snake);
      TargetId = PostgresIdentifierFormatter.FormatColumn("TargetId", snake);
      SubjectId = PostgresIdentifierFormatter.FormatColumn("SubjectId", snake);
      Message = PostgresIdentifierFormatter.FormatColumn("Message", snake);
      PayloadJson = PostgresIdentifierFormatter.FormatColumn("PayloadJson", snake);
      ExtraJson = PostgresIdentifierFormatter.FormatColumn("ExtraJson", snake);
      TraceId = PostgresIdentifierFormatter.FormatColumn("TraceId", snake);
      CorrelationId = PostgresIdentifierFormatter.FormatColumn("CorrelationId", snake);
      OperationId = PostgresIdentifierFormatter.FormatColumn("OperationId", snake);
      ClientIp = PostgresIdentifierFormatter.FormatColumn("ClientIp", snake);
      UserAgent = PostgresIdentifierFormatter.FormatColumn("UserAgent", snake);
      PreviousHash = PostgresIdentifierFormatter.FormatColumn("PreviousHash", snake);
      Hash = PostgresIdentifierFormatter.FormatColumn("Hash", snake);

      UpToSequence = PostgresIdentifierFormatter.FormatColumn("UpToSequence", snake);
      HeadHash = PostgresIdentifierFormatter.FormatColumn("HeadHash", snake);
      SignedAtUtcTicks = PostgresIdentifierFormatter.FormatColumn("SignedAtUtcTicks", snake);
      KeyId = PostgresIdentifierFormatter.FormatColumn("KeyId", snake);
      Algorithm = PostgresIdentifierFormatter.FormatColumn("Algorithm", snake);
      SignatureBase64 = PostgresIdentifierFormatter.FormatColumn("SignatureBase64", snake);

      EntryColumnList = JoinColumns(
      [
         Id, OccurredAtUtcTicks, ScopeSequence, EventCode, EventVersion, Category, Severity,
         ScopeType, ScopeId, ActorId, TargetId, SubjectId, Message, PayloadJson, ExtraJson,
         TraceId, CorrelationId, OperationId, ClientIp, UserAgent, PreviousHash, Hash
      ]);

      CheckpointColumnList = JoinColumns(
      [
         Id, ScopeType, ScopeId, UpToSequence, HeadHash, SignedAtUtcTicks, KeyId, Algorithm, SignatureBase64
      ]);

      EntryCopyCommand = $"COPY {QualifiedEntriesTable} ({EntryColumnList}) FROM STDIN (FORMAT BINARY)";
   }

   private static string JoinColumns(ReadOnlySpan<string> columns)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         for (var i = 0; i < columns.Length; i++)
         {
            if (i > 0)
            {
               writer.Write(", ");
            }

            writer.Write(columns[i]);
         }

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }
}
