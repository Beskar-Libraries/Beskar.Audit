using Beskar.Audit.PostgreSql.Enums;

namespace Beskar.Audit.PostgreSql.Schema;

/// <summary>
/// Table naming, schema, index profile, and column naming conventions for PostgreSQL Beskar.Audit storage.
/// </summary>
public sealed class PostgresAuditSchemaOptions
{
   /// <summary>Optional PostgreSQL schema name (defaults to the connection's search path, typically <c>public</c>).</summary>
   public string? Schema { get; set; }

   /// <summary>Table name storing audit entries (defaults to <c>AuditLogs</c>).</summary>
   public string EntriesTableName { get; set; } = "AuditLogs";

   /// <summary>Table name storing signed hash-chain checkpoints (defaults to <c>AuditCheckpoints</c>).</summary>
   public string CheckpointsTableName { get; set; } = "AuditCheckpoints";

   /// <summary>Index profile applied when generating DDL (defaults to <see cref="PostgresAuditIndexProfile.HighThroughput"/>).</summary>
   public PostgresAuditIndexProfile IndexProfile { get; set; } = PostgresAuditIndexProfile.HighThroughput;

   /// <summary>
   /// When <c>true</c>, column identifiers are emitted in lowercase <c>snake_case</c>
   /// (matching <c>EFCore.NamingConventions</c> snake-case tables); otherwise PascalCase is preserved.
   /// </summary>
   public bool UseSnakeCaseColumnNames { get; set; }
}
