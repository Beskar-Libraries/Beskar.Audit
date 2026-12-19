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
   private readonly Lock _keyLock = new();
   private int _disposed;

   /// <summary>Creates a webhook audit sink configured with <paramref name="options"/>.</summary>
   public WebhookAuditSink(WebhookAuditSinkOptions options, HttpClient? httpClient = null)
   {
      _options = options ?? throw new ArgumentNullException(nameof(options));

      if (_options.Endpoint is null
         || !_options.Endpoint.IsAbsoluteUri
         || (_options.Endpoint.Scheme != Uri.UriSchemeHttp && _options.Endpoint.Scheme != Uri.UriSchemeHttps))
      {
         throw new ArgumentException("Endpoint must be an absolute HTTP or HTTPS URI.", nameof(options));
      }

      _httpClient = httpClient ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }, disposeHandler: true);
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

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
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
   /// using constant-time comparison (for webhooks sent without a timestamp header).
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> payload,
      string? signatureHeader,
      string hmacSecret)
      => VerifySignatureCore(payload, timestampHeader: null, signatureHeader, hmacSecret);

   /// <summary>
   /// Verifies an incoming webhook <c>X-Beskar-Signature</c> and <c>X-Beskar-Timestamp</c> pair against
   /// <paramref name="payload"/> using constant-time comparison and optional replay-window enforcement.
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> payload,
      string? timestampHeader,
      string? signatureHeader,
      string hmacSecret,
      TimeSpan? maxAge = null,
      TimeProvider? timeProvider = null)
   {
      if (string.IsNullOrEmpty(timestampHeader)
         || timestampHeader.Length > 20
         || !long.TryParse(timestampHeader, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var unixSeconds))
      {
         return false;
      }

      if (maxAge.HasValue)
      {
         if (maxAge.Value < TimeSpan.Zero)
         {
            return false;
         }

         var nowSeconds = (timeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
         var skewSeconds = Int128.Abs((Int128)nowSeconds - unixSeconds);
         var maxAgeSeconds = (Int128)(maxAge.Value.Ticks / TimeSpan.TicksPerSecond);

         if (skewSeconds > maxAgeSeconds)
         {
            return false;
         }
      }

      return VerifySignatureCore(payload, timestampHeader, signatureHeader, hmacSecret);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      using (_keyLock.EnterScope())
      {
         if (_hmacKey is not null)
         {
            CryptographicOperations.ZeroMemory(_hmacKey);
         }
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

      string? timestampText = null;

      if (!string.IsNullOrEmpty(_options.TimestampHeaderName))
      {
         var unixSeconds = _options.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
         timestampText = unixSeconds.ToString(CultureInfo.InvariantCulture);
         request.Headers.TryAddWithoutValidation(_options.TimestampHeaderName, timestampText);
      }

      if (_hmacKey is not null)
      {
         var signatureHeader = ComputeSignatureHeader(body, timestampText);
         request.Headers.TryAddWithoutValidation(_options.SignatureHeaderName, signatureHeader);
      }

      using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
      response.EnsureSuccessStatusCode();
   }

   private string ComputeSignatureHeader(ReadOnlySpan<byte> body, string? timestampText)
   {
      Span<byte> mac = stackalloc byte[TagSizeBytes];

      using (_keyLock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
         ComputeHmac(_hmacKey!, body, timestampText, mac);
      }

      try
      {
         Span<char> headerChars = stackalloc char[SignaturePrefix.Length + (TagSizeBytes * 2)];
         SignaturePrefix.AsSpan().CopyTo(headerChars);
         Convert.TryToHexStringLower(mac, headerChars[SignaturePrefix.Length..], out _);

         return new string(headerChars);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(mac);
      }
   }

   private static bool VerifySignatureCore(
      ReadOnlySpan<byte> payload,
      string? timestampHeader,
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
         ComputeHmac(keySpan[..written], payload, timestampHeader, expectedMac);

         return CryptographicOperations.FixedTimeEquals(expectedMac, providedMac);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keySpan);
         CryptographicOperations.ZeroMemory(expectedMac);
      }
   }

   private static void ComputeHmac(
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> payload,
      string? timestampText,
      Span<byte> destination)
   {
      if (string.IsNullOrEmpty(timestampText))
      {
         HMACSHA256.HashData(key, payload, destination);
         return;
      }

      using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
      var timestampByteCount = Encoding.UTF8.GetByteCount(timestampText);
      Span<byte> timestampStack = stackalloc byte[32];

      using var timestampOwner = timestampByteCount <= timestampStack.Length
         ? new SpanOwner<byte>(timestampStack[..timestampByteCount])
         : new SpanOwner<byte>(timestampByteCount, clearArray: false);

      var written = Encoding.UTF8.GetBytes(timestampText.AsSpan(), timestampOwner.Span);

      hmac.AppendData(timestampOwner.Span[..written]);
      hmac.AppendData("."u8);
      hmac.AppendData(payload);
      hmac.GetHashAndReset(destination);
   }
}
