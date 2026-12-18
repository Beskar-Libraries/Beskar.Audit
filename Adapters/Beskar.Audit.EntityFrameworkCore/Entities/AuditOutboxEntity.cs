namespace Beskar.Audit.EntityFrameworkCore.Entities;

/// <summary>
/// Transactional outbox row guaranteeing at-least-once delivery of audit events to external SIEMs, webhooks, or queues.
/// </summary>
public sealed class AuditOutboxEntity
{
   /// <summary>Unique outbox row identifier.</summary>
   public Guid Id { get; set; }

   /// <summary>Foreign identifier referencing <see cref="AuditEntryEntity.Id"/>.</summary>
   public Guid AuditEntryId { get; set; }

   /// <summary>Serialized NDJSON line payload ready for downstream relay.</summary>
   public string PayloadLineJson { get; set; } = string.Empty;

   /// <summary>UTC ticks when this outbox row was enqueued.</summary>
   public long CreatedAtUtcTicks { get; set; }

   /// <summary>UTC ticks when this outbox row is next eligible for delivery.</summary>
   public long NextAttemptAtUtcTicks { get; set; }

   /// <summary>Total delivery attempts made so far.</summary>
   public int AttemptCount { get; set; }

   /// <summary>Last delivery error message, if any.</summary>
   public string? LastError { get; set; }

   /// <summary>UTC ticks when delivery succeeded, or <c>null</c> while pending.</summary>
   public long? ProcessedAtUtcTicks { get; set; }

   /// <summary>Indicates whether the row exhausted retries and was dead-lettered.</summary>
   public bool DeadLettered { get; set; }
}
