using System.Diagnostics;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Context;

/// <summary>
/// Populates unset fields on <see cref="AuditContextData"/> from <see cref="AuditAmbientContext"/> and <see cref="Activity.Current"/>.
/// </summary>
public sealed class AuditAmbientContextEnricher : IAuditContextEnricher
{
   /// <summary>Shared stateless ambient context enricher instance.</summary>
   public static AuditAmbientContextEnricher Instance { get; } = new();

   /// <inheritdoc />
   public void Enrich(ref AuditContextData context)
   {
      var ambient = AuditAmbientContext.Current;

      context.ActorId ??= ambient.ActorId;
      context.TraceId ??= ambient.TraceId;
      context.CorrelationId ??= ambient.CorrelationId;
      context.OperationId ??= ambient.OperationId;
      context.ClientIp ??= ambient.ClientIp;
      context.UserAgent ??= ambient.UserAgent;
      context.Language ??= ambient.Language;

      if (context.TraceId is null && Activity.Current is { TraceId: var traceId } && traceId != default)
      {
         context.TraceId = traceId.ToString();
      }
   }
}
