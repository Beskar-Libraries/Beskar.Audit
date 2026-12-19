using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Tests.Helpers;

public sealed class SimpleTestEnricher : IAuditContextEnricher
{
   public void Enrich(ref AuditContextData context)
   {
      context.CorrelationId ??= "corr-from-generic-enricher";
      context.ClientIp ??= "203.0.113.5";
   }
}
