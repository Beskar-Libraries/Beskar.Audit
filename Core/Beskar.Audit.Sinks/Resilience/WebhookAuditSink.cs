using System.Buffers;
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Sinks.Internal;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Sinks.Resilience;

/// <summary>
/// Signed HTTP webhook audit sink delivering single JSON or batched NDJSON payloads with optional
/// <c>X-Beskar-Signature: sha256=...</c> HMAC-SHA256 authentication.
/// </summary>
public sealed class WebhookAuditSink : IAuditSink, IDisposable
{
   private const string SignaturePrefix = "sha256=";
   private const int TagSizeBytes = 32;
   private const int StackByteThreshold = 256;

   private readonly HttpClient _httpClient;
   private readonly bool _ownsHttpClient;
   private readonly WebhookAuditSinkOptions _options;
   private readonly byte[]? _hmacKey;
   private int _disposed;

   /// <summary>Creates a webhook audit sink configured with <paramref name="options"/>.</summary>
   public WebhookAuditSink(WebhookAuditSinkOptions options, HttpClient? httpClient = null)
   {
      _options = options ?? throw new ArgumentNullException(nameof(options));

      if (_options.Endpoint is null)
      {
         throw new ArgumentException("Endpoint must be specified.", nameof(options));
      }

      _httpClient = httpClient ?? new HttpClient();
      _ownsHttpClient = httpClient is null;

      if (!string.IsNullOrEmpty(_options.HmacSecret))
      {
         _hmacKey = Encoding.UTF8.GetBytes(_options.HmacSecret);
      }
   }

   /// <summary>Creates a webhook audit sink posting to <paramref name="endpoint"/>.</summary>
   public WebhookAuditSink(Uri endpoint, string? hmacSecret = null, HttpClient? httpClient = null)
      : this(
         new WebhookAuditSinkOptions
         {
            Endpoint = endpoint ?? throw new ArgumentNullException(nameof(endpoint)),
            HmacSecret = hmacSecret
         },
         httpClient)
   {
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var buffer = new ArrayBufferWriter<byte>(384);
      AuditNdjsonCodec.WriteLine(buffer, record);

      await SendPayloadAsync(buffer.WrittenSpan.ToArray(), "application/json", ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (records.Count == 0)
      {
         return;
      }

      if (records.Count == 1)
      {
         await WriteAsync(records[0], ct).ConfigureAwait(false);
         return;
      }

      var buffer = new ArrayBufferWriter<byte>(Math.Min(records.Count * 256, 64 * 1024));

      for (var i = 0; i < records.Count; i++)
      {
         AuditNdjsonCodec.WriteLine(buffer, records[i]);
      }

      await SendPayloadAsync(buffer.WrittenSpan.ToArray(), "application/x-ndjson", ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Verifies an incoming webhook <c>X-Beskar-Signature</c> header against <paramref name="payload"/>
   /// using constant-time comparison.
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> payload,
      string? signatureHeader,
      string hmacSecret)
   {
      if (string.IsNullOrEmpty(signatureHeader) || string.IsNullOrEmpty(hmacSecret))
      {
         return false;
      }

      var headerSpan = signatureHeader.AsSpan();

      if (!headerSpan.StartsWith(SignaturePrefix.AsSpan(), StringComparison.Ordinal))
      {
         return false;
      }

      var hexSpan = headerSpan[SignaturePrefix.Length..];

      if (hexSpan.Length != TagSizeBytes * 2)
      {
         return false;
      }

      Span<byte> providedMac = stackalloc byte[TagSizeBytes];

      if (Convert.FromHexString(hexSpan, providedMac, out _, out var decoded) != OperationStatus.Done
         || decoded != TagSizeBytes)
      {
         return false;
      }

      var keyByteCount = Encoding.UTF8.GetByteCount(hmacSecret);
      Span<byte> keyStack = stackalloc byte[StackByteThreshold];
      using var keyOwner = keyByteCount <= keyStack.Length
         ? new SpanOwner<byte>(keyStack[..keyByteCount])
         : new SpanOwner<byte>(keyByteCount, clearArray: false);

      var keySpan = keyOwner.Span;
      Span<byte> expectedMac = stackalloc byte[TagSizeBytes];

      try
      {
         var written = Encoding.UTF8.GetBytes(hmacSecret.AsSpan(), keySpan);
         HMACSHA256.HashData(keySpan[..written], payload, expectedMac);

         return CryptographicOperations.FixedTimeEquals(expectedMac, providedMac);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keySpan);
         CryptographicOperations.ZeroMemory(expectedMac);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      if (_hmacKey is not null)
      {
         CryptographicOperations.ZeroMemory(_hmacKey);
      }

      if (_ownsHttpClient)
      {
         _httpClient.Dispose();
      }
   }

   private async ValueTask SendPayloadAsync(byte[] body, string mediaType, CancellationToken ct)
   {
      using var request = new HttpRequestMessage(HttpMethod.Post, _options.Endpoint);
      request.Content = new ByteArrayContent(body);

      request.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);

      foreach (var header in _options.Headers)
      {
         request.Headers.TryAddWithoutValidation(header.Key, header.Value);
      }

      if (!string.IsNullOrEmpty(_options.TimestampHeaderName))
      {
         var unixSeconds = _options.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
         request.Headers.TryAddWithoutValidation(_options.TimestampHeaderName, unixSeconds.ToString(CultureInfo.InvariantCulture));
      }

      if (_hmacKey is not null)
      {
         Span<byte> mac = stackalloc byte[TagSizeBytes];
         HMACSHA256.HashData(_hmacKey, body, mac);

         Span<char> headerChars = stackalloc char[SignaturePrefix.Length + (TagSizeBytes * 2)];
         SignaturePrefix.AsSpan().CopyTo(headerChars);
         Convert.TryToHexStringLower(mac, headerChars[SignaturePrefix.Length..], out _);

         request.Headers.TryAddWithoutValidation(_options.SignatureHeaderName, new string(headerChars));
      }

      using var response = await _httpClient.SendAsync(request, ct).ConfigureAwait(false);
      response.EnsureSuccessStatusCode();
   }
}
