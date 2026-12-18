using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Handles real-time security or behavioral anomaly alerts emitted by audit detection rules.
/// </summary>
public interface IAuditAlertHandler
{
   /// <summary>Processes a triggered <paramref name="alert"/> asynchronously.</summary>
   public ValueTask HandleAsync(AuditAlert alert, CancellationToken ct = default);
}
