using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Example.Core.Streaming;

public sealed class ConsoleAlertHandler : IAuditAlertHandler
{
   public ValueTask HandleAsync(AuditAlert alert, CancellationToken ct = default)
   {
      Console.WriteLine($"  [ALERT][{alert.Severity}] {alert.RuleName}: {alert.Summary}");
      return ValueTask.CompletedTask;
   }
}
