using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Enums;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// Schema, table-name, and index-profile options for configuring Beskar.Audit EF Core entities.
/// </summary>
public sealed class BeskarAuditModelOptions
{
   /// <summary>Secondary index profile applied to the audit entries table (default: <see cref="AuditIndexProfile.Full"/>).</summary>
   public AuditIndexProfile IndexProfile { get; set; } = AuditIndexProfile.Full;

   /// <summary>Optional relational schema name applied to all Beskar.Audit tables.</summary>
   public string? Schema { get; set; }

   /// <summary>Optional custom table name for <see cref="AuditEntryEntity"/>.</summary>
   public string? EntriesTableName { get; set; }

   /// <summary>Optional custom table name for <see cref="AuditScopeHeadEntity"/>.</summary>
   public string? ScopeHeadsTableName { get; set; }

   /// <summary>Optional custom table name for <see cref="AuditOutboxEntity"/>.</summary>
   public string? OutboxTableName { get; set; }

   /// <summary>Optional custom table name for <see cref="AuditCheckpointEntity"/>.</summary>
   public string? CheckpointsTableName { get; set; }

   /// <summary>Optional custom table name for <see cref="AuditSubjectKeyEntity"/>.</summary>
   public string? SubjectKeysTableName { get; set; }
}
