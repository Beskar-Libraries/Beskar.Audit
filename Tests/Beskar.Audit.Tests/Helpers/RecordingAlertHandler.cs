using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Tests.Helpers;

public sealed class RecordingAlertHandler(bool throwOnHandle = false) : IAuditAlertHandler
{
   private readonly List<AuditAlert> _alerts = [];

   public IReadOnlyList<AuditAlert> Alerts => _alerts;

   public ValueTask HandleAsync(AuditAlert alert, CancellationToken ct = default)
   {
      if (throwOnHandle)
      {
         throw new InvalidOperationException("Alert handler failure.");
      }

      _alerts.Add(alert);
      return ValueTask.CompletedTask;
   }
}
