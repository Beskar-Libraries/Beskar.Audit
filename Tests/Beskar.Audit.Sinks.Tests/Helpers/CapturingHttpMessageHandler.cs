using System.Net;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class CapturingHttpMessageHandler(HttpStatusCode statusCode = HttpStatusCode.OK) : HttpMessageHandler
{
   private readonly List<(Uri? Uri, string? MediaType, Dictionary<string, string> Headers, byte[] Body)> _requests = [];

   public HttpStatusCode StatusCode { get; set; } = statusCode;

   public IReadOnlyList<(Uri? Uri, string? MediaType, Dictionary<string, string> Headers, byte[] Body)> Requests => _requests;

   protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
   {
      var body = request.Content is not null
         ? await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)
         : [];

      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      foreach (var header in request.Headers)
      {
         headers[header.Key] = string.Join(",", header.Value);
      }

      _requests.Add((
         request.RequestUri,
         request.Content?.Headers.ContentType?.MediaType,
         headers,
         body));

      return new HttpResponseMessage(StatusCode);
   }
}
