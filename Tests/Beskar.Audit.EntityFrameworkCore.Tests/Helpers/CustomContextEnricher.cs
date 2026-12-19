using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CustomContextEnricher : IAuditContextEnricher
{
   public string? ActorId { get; init; }

   public string? TraceId { get; init; }

   public string? CorrelationId { get; init; }

   public AuditOperationId? OperationId { get; init; }

   public string? ClientIp { get; init; }

   public string? UserAgent { get; init; }

   public void Enrich(ref AuditContextData context)
   {
      if (ActorId is not null)
      {
         context.ActorId = ActorId;
      }

      if (TraceId is not null)
      {
         context.TraceId = TraceId;
      }

      if (CorrelationId is not null)
      {
         context.CorrelationId = CorrelationId;
      }

      if (OperationId.HasValue)
      {
         context.OperationId = OperationId;
      }

      if (ClientIp is not null)
      {
         context.ClientIp = ClientIp;
      }

      if (UserAgent is not null)
      {
         context.UserAgent = UserAgent;
      }
   }
}
