namespace Beskar.Audit.Sinks.Resilience;

/// <summary>
/// Configuration options for <see cref="WebhookAuditSink"/> signed HTTP delivery.
/// </summary>
public sealed class WebhookAuditSinkOptions
{
   /// <summary>Target HTTP/HTTPS webhook collector endpoint.</summary>
   public required Uri Endpoint { get; set; }

   /// <summary>Optional shared secret used to sign outgoing payloads with HMAC-SHA256.</summary>
   public string? HmacSecret { get; set; }

   /// <summary>HTTP header name carrying the HMAC signature (default: <c>X-Beskar-Signature</c>).</summary>
   public string SignatureHeaderName { get; set; } = "X-Beskar-Signature";

   /// <summary>HTTP header name carrying the UTC Unix timestamp in seconds (default: <c>X-Beskar-Timestamp</c>).</summary>
   public string TimestampHeaderName { get; set; } = "X-Beskar-Timestamp";

   /// <summary>Optional static custom headers attached to every outgoing webhook request (for example, authorization tokens).</summary>
   public Dictionary<string, string> Headers { get; } = new(StringComparer.OrdinalIgnoreCase);

   /// <summary>Time source used to stamp webhook delivery timestamps.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}
