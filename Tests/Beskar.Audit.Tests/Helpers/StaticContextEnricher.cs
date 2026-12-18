using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Tests.Helpers;

public sealed class StaticContextEnricher(string correlationId, string userAgent) : IAuditContextEnricher
{
   public void Enrich(ref AuditContextData context)
   {
      context.CorrelationId ??= correlationId;
      context.UserAgent ??= userAgent;
   }
}
