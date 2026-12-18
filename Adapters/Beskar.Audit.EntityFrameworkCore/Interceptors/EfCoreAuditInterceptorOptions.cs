using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

/// <summary>
/// Configuration controlling transactional hash chaining, outbox staging, default severity,
/// and clock injection for <see cref="BeskarAuditSaveChangesInterceptor"/>.
/// </summary>
public sealed class EfCoreAuditInterceptorOptions
{
   /// <summary>Enables transactional per-scope hash chaining on intercepted audit entries.</summary>
   public bool EnableTransactionalHashChain { get; set; }

   /// <summary>Stages an outbox row atomically alongside each intercepted audit entry.</summary>
   public bool EnableOutbox { get; set; }

   /// <summary>Default severity assigned to automatically captured entity change entries.</summary>
   public AuditSeverity DefaultSeverity { get; set; } = AuditSeverity.Info;

   /// <summary>Time source used for intercepted audit record timestamps and UUIDv7 identifiers.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}
