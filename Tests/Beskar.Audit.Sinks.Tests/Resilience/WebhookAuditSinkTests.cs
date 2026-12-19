using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Resilience;

public sealed class WebhookAuditSinkTests
{
   [Test]
   public async Task VerifySignatureAcceptsExactPastMaxAgeBoundaryAndRejectsOneSecondOlder()
   {
      var clock = new DeterministicTimeProvider();
      var secret = "replay-window-secret";
      var payload = "{\"code\":\"ev.1\"}\n"u8.ToArray();
      var maxAge = TimeSpan.FromMinutes(5);

      var exactPastTs = (clock.GetUtcNow().ToUnixTimeSeconds() - 300).ToString(CultureInfo.InvariantCulture);
      var exactPastSig = ComputeSignature(secret, exactPastTs, payload);

      var expiredTs = (clock.GetUtcNow().ToUnixTimeSeconds() - 301).ToString(CultureInfo.InvariantCulture);
      var expiredSig = ComputeSignature(secret, expiredTs, payload);

      await Assert.That(WebhookAuditSink.VerifySignature(payload, exactPastTs, exactPastSig, secret, maxAge, clock)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, expiredTs, expiredSig, secret, maxAge, clock)).IsFalse();
   }

   [Test]
   public async Task VerifySignatureAcceptsExactFutureMaxAgeBoundaryAndRejectsOneSecondFurther()
   {
      var clock = new DeterministicTimeProvider();
      var secret = "future-skew-secret";
      var payload = "{\"code\":\"ev.2\"}\n"u8.ToArray();
      var maxAge = TimeSpan.FromMinutes(5);

      var exactFutureTs = (clock.GetUtcNow().ToUnixTimeSeconds() + 300).ToString(CultureInfo.InvariantCulture);
      var exactFutureSig = ComputeSignature(secret, exactFutureTs, payload);

      var tooFutureTs = (clock.GetUtcNow().ToUnixTimeSeconds() + 301).ToString(CultureInfo.InvariantCulture);
      var tooFutureSig = ComputeSignature(secret, tooFutureTs, payload);

      await Assert.That(WebhookAuditSink.VerifySignature(payload, exactFutureTs, exactFutureSig, secret, maxAge, clock)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, tooFutureTs, tooFutureSig, secret, maxAge, clock)).IsFalse();
   }

   [Test]
   public async Task VerifySignatureRejectsMalformedAndOverflowTimestamps()
   {
      var clock = new DeterministicTimeProvider();
      var secret = "malformed-ts-secret";
      var payload = "{\"code\":\"ev.3\"}\n"u8.ToArray();
      string?[] badTimestamps =
      [
         null,
         string.Empty,
         "   ",
         "not-a-number",
         "12345abc",
         new string('1', 21),
         "99999999999999999999",
         "-99999999999999999999",
         "1700000000.5"
      ];

      for (var i = 0; i < badTimestamps.Length; i++)
      {
         var ts = badTimestamps[i];
         var sig = ComputeSignature(secret, ts, payload);

         await Assert.That(WebhookAuditSink.VerifySignature(payload, ts, sig, secret, TimeSpan.FromMinutes(5), clock)).IsFalse();
      }
   }

   [Test]
   public async Task VerifySignatureRejectsTimestampAtInt64MinValueSkewWithoutThrowing()
   {
      var clock = new DeterministicTimeProvider();
      var secret = "extreme-skew-secret";
      var payload = "{\"code\":\"ev.skew\"}\n"u8.ToArray();
      var nowSeconds = clock.GetUtcNow().ToUnixTimeSeconds();
      var craftedTimestamp = unchecked(nowSeconds - long.MinValue).ToString(CultureInfo.InvariantCulture);
      var signature = ComputeSignature(secret, craftedTimestamp, payload);

      var isValid = WebhookAuditSink.VerifySignature(
         payload,
         craftedTimestamp,
         signature,
         secret,
         TimeSpan.FromMinutes(5),
         clock);

      await Assert.That(isValid).IsFalse();
   }

   [Test]
   public async Task VerifySignatureThreeArgVerifiesTimestampLessSignature()
   {
      var secret = "timestamp-less-secret";
      var payload = "{\"code\":\"ev.raw\"}\n"u8.ToArray();
      var validSig = ComputeSignature(secret, null, payload);

      await Assert.That(WebhookAuditSink.VerifySignature(payload, validSig, secret)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, validSig, "other-secret")).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, validSig, string.Empty)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, string.Empty, secret)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(payload, null, secret)).IsFalse();
   }

   [Test]
   public async Task WriteAsyncWithEmptyTimestampHeaderNameOmitsTimestampAndSignsRawBody()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var secret = "raw-body-hmac-secret";

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/raw"),
            HmacSecret = secret,
            TimestampHeaderName = string.Empty,
            TimeProvider = clock
         },
         client);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.notimestamp"));

      var request = handler.Requests[0];

      await Assert.That(request.Headers.ContainsKey("X-Beskar-Timestamp")).IsFalse();
      await Assert.That(request.Headers.TryGetValue("X-Beskar-Signature", out var signature)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, signature, secret)).IsTrue();
      await Assert.That(signature).IsEqualTo(ComputeSignature(secret, null, request.Body));
   }

   [Test]
   public async Task WriteAsyncMatchesIndependentHmacSha256TestVector()
   {
      var clock = new DeterministicTimeProvider(new DateTimeOffset(2026, 6, 15, 8, 30, 0, TimeSpan.Zero));
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var secret = "independent-vector-secret-key";

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/vector"),
            HmacSecret = secret,
            TimeProvider = clock
         },
         client);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.vector", message: "hello"));

      var request = handler.Requests[0];
      var expectedTs = clock.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
      var expectedSig = ComputeSignature(secret, expectedTs, request.Body);

      await Assert.That(request.MediaType).IsEqualTo("application/json");
      await Assert.That(request.Headers["X-Beskar-Timestamp"]).IsEqualTo(expectedTs);
      await Assert.That(request.Headers["X-Beskar-Signature"]).IsEqualTo(expectedSig);
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, expectedTs, expectedSig, secret, TimeSpan.FromSeconds(1), clock)).IsTrue();
   }

   [Test]
   public async Task WriteBatchAsyncSendsNdjsonPayloadAndValidIndependentHmacSignature()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var secret = "batch-vector-secret";

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/batch"),
            HmacSecret = secret,
            TimeProvider = clock
         },
         client);

      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.batch.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "wh.batch.2");
      var r3 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "wh.batch.3");

      await sink.WriteBatchAsync([r1, r2, r3]);

      var request = handler.Requests[0];
      var bodyText = Encoding.UTF8.GetString(request.Body);
      var lines = bodyText.Split('\n', StringSplitOptions.RemoveEmptyEntries);
      var ts = request.Headers["X-Beskar-Timestamp"];
      var sig = request.Headers["X-Beskar-Signature"];

      await Assert.That(request.MediaType).IsEqualTo("application/x-ndjson");
      await Assert.That(lines.Length).IsEqualTo(3);
      await Assert.That(lines[0]).Contains("\"code\":\"wh.batch.1\"");
      await Assert.That(lines[1]).Contains("\"code\":\"wh.batch.2\"");
      await Assert.That(lines[2]).Contains("\"code\":\"wh.batch.3\"");
      await Assert.That(sig).IsEqualTo(ComputeSignature(secret, ts, request.Body));
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, ts, sig, secret, TimeSpan.FromMinutes(1), clock)).IsTrue();
   }

   [Test]
   public async Task WriteAsyncUnsignedModeWithNullOrEmptySecretOmitsSignatureHeader()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);

      using var nullSecretSink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/unsigned-null"),
            HmacSecret = null,
            TimeProvider = clock
         },
         client);

      using var emptySecretSink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/unsigned-empty"),
            HmacSecret = string.Empty,
            TimeProvider = clock
         },
         client);

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.unsigned");

      await nullSecretSink.WriteAsync(record);
      await emptySecretSink.WriteAsync(record);

      await Assert.That(handler.Requests.Count).IsEqualTo(2);
      await Assert.That(handler.Requests[0].Headers.ContainsKey("X-Beskar-Signature")).IsFalse();
      await Assert.That(handler.Requests[0].Headers.ContainsKey("X-Beskar-Timestamp")).IsTrue();
      await Assert.That(handler.Requests[1].Headers.ContainsKey("X-Beskar-Signature")).IsFalse();
      await Assert.That(handler.Requests[1].Headers.ContainsKey("X-Beskar-Timestamp")).IsTrue();
   }

   [Test]
   public async Task WriteAsyncAndVerifySignatureSupportSecretsExceeding256Bytes()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var longSecret = new string('K', 400);

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/long-secret"),
            HmacSecret = longSecret,
            TimeProvider = clock
         },
         client);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.long.secret"));

      var request = handler.Requests[0];
      var ts = request.Headers["X-Beskar-Timestamp"];
      var sig = request.Headers["X-Beskar-Signature"];

      await Assert.That(sig).IsEqualTo(ComputeSignature(longSecret, ts, request.Body));
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, ts, sig, longSecret, TimeSpan.FromMinutes(1), clock)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, ts, sig, longSecret + "x", TimeSpan.FromMinutes(1), clock)).IsFalse();
   }

   [Test]
   public async Task WriteAsyncUsesCustomSignatureAndTimestampHeaderNames()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var secret = "custom-header-secret";

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/custom-headers"),
            HmacSecret = secret,
            SignatureHeaderName = "X-Custom-Sig",
            TimestampHeaderName = "X-Custom-Ts",
            TimeProvider = clock
         },
         client);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.custom.headers"));

      var request = handler.Requests[0];

      await Assert.That(request.Headers.ContainsKey("X-Beskar-Signature")).IsFalse();
      await Assert.That(request.Headers.ContainsKey("X-Beskar-Timestamp")).IsFalse();
      await Assert.That(request.Headers.TryGetValue("X-Custom-Ts", out var ts)).IsTrue();
      await Assert.That(request.Headers.TryGetValue("X-Custom-Sig", out var sig)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(request.Body, ts, sig, secret, TimeSpan.FromMinutes(1), clock)).IsTrue();
   }

   [Test]
   public async Task WriteAsyncThrowsHttpRequestExceptionForHttpErrorStatusMatrix()
   {
      var clock = new DeterministicTimeProvider();
      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.http.err");
      HttpStatusCode[] errorCodes =
      [
         HttpStatusCode.BadRequest,
         HttpStatusCode.Unauthorized,
         HttpStatusCode.Forbidden,
         HttpStatusCode.TooManyRequests,
         HttpStatusCode.InternalServerError,
         HttpStatusCode.BadGateway,
         HttpStatusCode.GatewayTimeout,
         HttpStatusCode.Found
      ];

      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/errors"), "secret", client);

      for (var i = 0; i < errorCodes.Length; i++)
      {
         handler.StatusCode = errorCodes[i];

         var exception = await Assert.That(async () => await sink.WriteAsync(record))
            .Throws<HttpRequestException>();

         await Assert.That(exception!.StatusCode).IsEqualTo(errorCodes[i]);
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task DefaultHttpHandlerFailsClosedOn302RedirectWithoutFollowing(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var acceptedConnections = 0;
      using var listener = new TcpListener(IPAddress.Loopback, 0);
      listener.Start();

      var port = ((IPEndPoint)listener.LocalEndpoint).Port;

      var serverTask = Task.Run(
         async () =>
         {
            try
            {
               while (!ct.IsCancellationRequested)
               {
                  using var tcpClient = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                  Interlocked.Increment(ref acceptedConnections);

                  await using var stream = tcpClient.GetStream();
                  await DrainHttpRequestAsync(stream, ct).ConfigureAwait(false);

                  var response = string.Create(
                     CultureInfo.InvariantCulture,
                     $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

                  var bytes = Encoding.ASCII.GetBytes(response);
                  await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
                  await stream.FlushAsync(ct).ConfigureAwait(false);
                  break;
               }
            }
            catch (OperationCanceledException)
            {
            }
            catch (SocketException)
            {
            }
         },
         ct);

      try
      {
         var endpoint = new Uri(string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{port}/ingest"));
         using var sink = new WebhookAuditSink(endpoint, "redirect-secret");
         var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.redirect");

         var exception = await Assert.That(async () => await sink.WriteAsync(record, ct))
            .Throws<HttpRequestException>();

         await Assert.That(exception!.StatusCode).IsEqualTo(HttpStatusCode.Found);
         await Assert.That(Volatile.Read(ref acceptedConnections)).IsEqualTo(1);
      }
      finally
      {
         listener.Stop();
         await serverTask;
      }
   }

   [Test]
   public async Task WriteAsyncPropagatesNetworkHttpRequestException()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new DelegateHttpMessageHandler((_, _) => throw new HttpRequestException("Simulated DNS failure."));
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/net"), null, client);

      await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
         .Throws<HttpRequestException>();
   }

   [Test]
   public async Task WriteAsyncPropagatesTimeoutTaskCanceledException()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new DelegateHttpMessageHandler((_, _) => throw new TaskCanceledException("Simulated HTTP timeout."));
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/timeout"), null, client);

      await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
         .Throws<TaskCanceledException>();
   }

   [Test]
   public async Task WriteAsyncPropagatesCallerCancellation()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new DelegateHttpMessageHandler(static (_, token) =>
      {
         token.ThrowIfCancellationRequested();
         return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
      });
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/cancel"), null, client);
      using var cts = new CancellationTokenSource();
      await cts.CancelAsync();

      await Assert.That(async () => await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow()), cts.Token))
         .Throws<OperationCanceledException>();
   }

   [Test]
   public async Task WriteBatchAsyncThrowsHttpRequestExceptionOnServerError()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.InternalServerError);
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/batch-err"), "secret", client);

      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.b.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "wh.b.2");

      var exception = await Assert.That(async () => await sink.WriteBatchAsync([r1, r2]))
         .Throws<HttpRequestException>();

      await Assert.That(exception!.StatusCode).IsEqualTo(HttpStatusCode.InternalServerError);
   }

   [Test]
   public async Task WriteBatchAsyncThrowsArgumentNullExceptionWhenBatchContainsNullElement()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      using var sink = new WebhookAuditSink(new Uri("https://siem.example.test/null-element"), "secret", client);
      var validRecord = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.batch.valid");

      await Assert.That(async () => await sink.WriteBatchAsync([validRecord, null!]))
         .Throws<ArgumentNullException>();

      await Assert.That(handler.Requests.Count).IsEqualTo(0);
   }

   [Test]
   public async Task DisposeDoesNotDisposeInjectedHttpClientAndThrowsOnSubsequentBatchWrites()
   {
      var clock = new DeterministicTimeProvider();
      var sendCount = 0;
      using var handler = new DelegateHttpMessageHandler((_, _) =>
      {
         Interlocked.Increment(ref sendCount);
         return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
      });
      using var client = new HttpClient(handler);

      var sink = new WebhookAuditSink(new Uri("https://siem.example.test/owned"), "secret", client);
      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wh.own.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "wh.own.2");

      await sink.WriteAsync(r1);
      sink.Dispose();

      await Assert.That(handler.IsDisposed).IsFalse();
      await Assert.That(async () => await sink.WriteBatchAsync([r1, r2])).Throws<ObjectDisposedException>();

      using var followup = await client.GetAsync(new Uri("https://siem.example.test/still-alive"));

      await Assert.That(followup.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(Volatile.Read(ref sendCount)).IsEqualTo(2);
   }

   [Test]
   public async Task OwnedHttpClientConstructorAndArgumentGuardsWorkCleanly()
   {
      var clock = new DeterministicTimeProvider();

      await Assert.That(() => new WebhookAuditSink(options: null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new WebhookAuditSink(endpoint: null!)).Throws<ArgumentNullException>();

      using var ownedSink = new WebhookAuditSink(new Uri("https://siem.example.test/owned-client"), "owned-secret");

      await Assert.That(async () => await ownedSink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await ownedSink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await ownedSink.WriteBatchAsync([null!])).Throws<ArgumentNullException>();

      ownedSink.Dispose();
      ownedSink.Dispose();

      await Assert.That(async () => await ownedSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow())))
         .Throws<ObjectDisposedException>();
      await Assert.That(async () => await ownedSink.WriteBatchAsync([TestRecordFactory.Create(clock.GetUtcNow())]))
         .Throws<ObjectDisposedException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentWriteAsyncAndDisposeOnlySucceedsOrThrowsObjectDisposedException(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new DelegateHttpMessageHandler(static (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
      using var client = new HttpClient(handler);
      var sink = new WebhookAuditSink(new Uri("https://siem.example.test/race"), "race-secret", client);

      const int workerCount = 6;
      using var startBarrier = new CountdownEvent(workerCount + 1);
      var unexpectedErrors = new List<Exception>();
      var errorLock = new Lock();

      var tasks = new Task[workerCount];

      for (var i = 0; i < workerCount; i++)
      {
         var workerId = i;
         tasks[i] = Task.Run(
            async () =>
            {
               startBarrier.Signal();
               startBarrier.Wait(ct);

               for (var n = 0; n < 30; n++)
               {
                  var rec = TestRecordFactory.Create(
                     clock.GetUtcNow(),
                     eventCode: string.Create(CultureInfo.InvariantCulture, $"race.{workerId}.{n}"));

                  try
                  {
                     await sink.WriteAsync(rec, ct).ConfigureAwait(false);
                  }
                  catch (ObjectDisposedException)
                  {
                     break;
                  }
                  catch (Exception ex)
                  {
                     using (errorLock.EnterScope())
                     {
                        unexpectedErrors.Add(ex);
                     }

                     break;
                  }
               }
            },
            ct);
      }

      var disposeTask = Task.Run(
         () =>
         {
            startBarrier.Signal();
            startBarrier.Wait(ct);
            sink.Dispose();
         },
         ct);

      await Task.WhenAll([.. tasks, disposeTask]);

      await Assert.That(unexpectedErrors.Count).IsEqualTo(0);
   }

   private static string ComputeSignature(string secret, string? timestampText, byte[] body)
   {
      var keyBytes = Encoding.UTF8.GetBytes(secret);
      byte[] messageBytes;

      if (string.IsNullOrEmpty(timestampText))
      {
         messageBytes = body;
      }
      else
      {
         var prefix = Encoding.UTF8.GetBytes(timestampText + ".");
         messageBytes = new byte[prefix.Length + body.Length];
         prefix.CopyTo(messageBytes, 0);
         body.CopyTo(messageBytes, prefix.Length);
      }

      var mac = HMACSHA256.HashData(keyBytes, messageBytes);
      return "sha256=" + Convert.ToHexStringLower(mac);
   }

   private static async Task DrainHttpRequestAsync(NetworkStream stream, CancellationToken ct)
   {
      var buffer = new byte[4096];
      var headerBuilder = new StringBuilder();
      var totalRead = 0;
      var headerEndIndex = -1;

      while (headerEndIndex < 0)
      {
         var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);

         if (read == 0)
         {
            return;
         }

         headerBuilder.Append(Encoding.ASCII.GetString(buffer, 0, read));
         totalRead += read;
         headerEndIndex = headerBuilder.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal);
      }

      var headerText = headerBuilder.ToString();
      var bodyAlreadyRead = totalRead - (headerEndIndex + 4);
      var contentLength = 0;
      var lines = headerText[..headerEndIndex].Split("\r\n");

      for (var i = 1; i < lines.Length; i++)
      {
         if (lines[i].StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
         {
            var valueSpan = lines[i]["Content-Length:".Length..].Trim();
            int.TryParse(valueSpan, NumberStyles.Integer, CultureInfo.InvariantCulture, out contentLength);
            break;
         }
      }

      var remaining = contentLength - bodyAlreadyRead;

      while (remaining > 0)
      {
         var read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, remaining)), ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         remaining -= read;
      }
   }
}
