using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Memory;

/// <summary>
/// Zero-overhead no-op <see cref="IAuditSink"/> discarding all written records (useful for benchmarking and disabled-audit modes).
/// </summary>
public sealed class NullAuditSink : IAuditSink
{
   /// <summary>Shared stateless no-op sink instance.</summary>
   public static NullAuditSink Instance { get; } = new();

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      => ValueTask.CompletedTask;

   /// <inheritdoc />
   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
      => ValueTask.CompletedTask;
}
