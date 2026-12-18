using System.Net;
using Beskar.Audit.Sinks.Resilience;

namespace Beskar.Audit.Example.ResiliencePipeline.Infrastructure;

public sealed class SimulatedSiemHandler(string hmacSecret) : HttpMessageHandler
{
   public bool IsOutage { get; set; }

   public int VerifiedDeliveries { get; private set; }

   public int RejectedAttempts { get; private set; }

   public int VerifiedLinesReceived { get; private set; }

   protected override async Task<HttpResponseMessage> SendAsync(
      HttpRequestMessage request,
      CancellationToken cancellationToken)
   {
      if (IsOutage)
      {
         RejectedAttempts++;
         return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
      }

      var payload = request.Content is not null
         ? await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)
         : [];

      var signature = request.Headers.TryGetValues("X-Beskar-Signature", out var values)
         ? values.FirstOrDefault()
         : null;

      var timestamp = request.Headers.TryGetValues("X-Beskar-Timestamp", out var timestampValues)
         ? timestampValues.FirstOrDefault()
         : null;

      if (!WebhookAuditSink.VerifySignature(payload, timestamp, signature, hmacSecret))
      {
         return new HttpResponseMessage(HttpStatusCode.Unauthorized);
      }

      VerifiedDeliveries++;

      for (var i = 0; i < payload.Length; i++)
      {
         if (payload[i] == (byte)'\n')
         {
            VerifiedLinesReceived++;
         }
      }

      return new HttpResponseMessage(HttpStatusCode.OK);
   }
}
