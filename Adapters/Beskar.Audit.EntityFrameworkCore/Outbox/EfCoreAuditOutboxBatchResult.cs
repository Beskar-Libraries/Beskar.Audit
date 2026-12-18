namespace Beskar.Audit.EntityFrameworkCore.Outbox;

/// <summary>
/// Summary counters produced by a single <see cref="EfCoreAuditOutboxRelay{TContext}.ProcessBatchAsync"/> run.
/// </summary>
public readonly record struct EfCoreAuditOutboxBatchResult(int Processed, int Failed, int DeadLettered);
