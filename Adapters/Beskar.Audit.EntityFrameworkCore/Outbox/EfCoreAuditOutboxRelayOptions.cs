namespace Beskar.Audit.EntityFrameworkCore.Outbox;

/// <summary>
/// Configuration controlling polling batch size, retry backoff, dead-letter thresholds,
/// and clock injection for <see cref="EfCoreAuditOutboxRelay{TContext}"/>.
/// </summary>
public sealed class EfCoreAuditOutboxRelayOptions
{
   /// <summary>Maximum number of pending outbox rows processed per batch (defaults to <c>100</c>).</summary>
   public int BatchSize { get; set; } = 100;

   /// <summary>Maximum delivery attempts before a failing outbox row is dead-lettered (defaults to <c>5</c>).</summary>
   public int MaxAttempts { get; set; } = 5;

   /// <summary>Initial exponential backoff delay after the first failed delivery attempt.</summary>
   public TimeSpan BaseRetryDelay { get; set; } = TimeSpan.FromSeconds(2);

   /// <summary>Upper bound on exponential backoff retry delay.</summary>
   public TimeSpan MaxRetryDelay { get; set; } = TimeSpan.FromMinutes(10);

   /// <summary>Time source used for due-time evaluation, processed timestamps, and retry scheduling.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

   /// <summary>Optional callback invoked whenever delivery of an outbox row fails.</summary>
   public Action<Exception>? OnDeliveryError { get; set; }
}
