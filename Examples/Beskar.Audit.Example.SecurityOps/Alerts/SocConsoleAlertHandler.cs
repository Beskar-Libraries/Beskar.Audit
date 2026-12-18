using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Example.SecurityOps.Alerts;

public sealed class SocConsoleAlertHandler : IAuditAlertHandler
{
   public ValueTask HandleAsync(AuditAlert alert, CancellationToken ct = default)
   {
      Console.WriteLine($"  [SOC ALERT][{alert.Severity}] {alert.RuleName}: {alert.Summary}");
      return ValueTask.CompletedTask;
   }
}
