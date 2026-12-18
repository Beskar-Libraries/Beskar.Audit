using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;

namespace Beskar.Audit.EntityFrameworkCore.Stores;

/// <summary>
/// Configuration controlling persistence, transactional hash chaining, outbox emission,
/// concurrency retries, and bulk-insert acceleration for EF Core audit sinks.
/// </summary>
public sealed class EfCoreAuditSinkOptions
{
   /// <summary>
   /// When <c>false</c> (recommended inside domain transactions), <see cref="EfCoreAuditSink{TContext}"/>
   /// stages rows on the active <c>DbContext</c> so they commit or roll back atomically with domain changes.
   /// </summary>
   public bool AutoSaveChanges { get; set; }

   /// <summary>
   /// Enables multi-pod-safe transactional hash chaining backed by <see cref="AuditScopeHeadEntity"/>.
   /// </summary>
   public bool EnableTransactionalHashChain { get; set; }

   /// <summary>
   /// Atomically stages a serialized <see cref="AuditOutboxEntity"/> row in the same database transaction
   /// for at-least-once relay to external sinks.
   /// </summary>
   public bool EnableOutbox { get; set; }

   /// <summary>Maximum optimistic-concurrency retry attempts for <see cref="EfCoreFactoryAuditSink{TContext}"/>.</summary>
   public int MaxConcurrencyRetries { get; set; } = 8;

   /// <summary>
   /// When <c>true</c> (and <see cref="BulkInserter"/> is <c>null</c>), <see cref="EfCoreFactoryAuditSink{TContext}"/>
   /// uses <see cref="ParameterizedSqlBulkInserter"/> across SQLite, PostgreSQL, SQL Server, and MySQL.
   /// </summary>
   public bool UseBulkInsert { get; set; }

   /// <summary>
   /// Optional provider-native bulk inserter (for example, PostgreSQL binary <c>COPY</c>).
   /// When set, overrides <see cref="UseBulkInsert"/>.
   /// </summary>
   public IEfCoreAuditBulkInserter? BulkInserter { get; set; }
}
