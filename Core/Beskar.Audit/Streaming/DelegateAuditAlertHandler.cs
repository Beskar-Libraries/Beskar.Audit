using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Streaming;

/// <summary>
/// Delegate-backed <see cref="IAuditAlertHandler"/> for inline anomaly alert handling.
/// </summary>
public sealed class DelegateAuditAlertHandler(
   Func<AuditAlert, CancellationToken, ValueTask> handler) : IAuditAlertHandler
{
   private readonly Func<AuditAlert, CancellationToken, ValueTask> _handler =
      handler ?? throw new ArgumentNullException(nameof(handler));

   /// <inheritdoc />
   public ValueTask HandleAsync(AuditAlert alert, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(alert);

      return _handler(alert, ct);
   }
}
