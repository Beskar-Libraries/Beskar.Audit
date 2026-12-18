using System.Globalization;
using System.Net;
using System.Text;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Resilience;

public sealed class ResilienceAndWebhookTests
{
   [Test]
   public async Task ResilientAuditSinkRetriesOpensCircuitSpillsToWalAndReplaysAfterRecovery()
   {
      var tempWal = Path.Combine(Path.GetTempPath(), "beskar-audit-wal-test-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var primary = new ScriptedAuditSink();
         var retryAttempts = new List<int>();
         var errorCount = 0;
         var spillCount = 0;

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 2,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 2,
               CircuitBreakerOpenDuration = TimeSpan.FromSeconds(30),
               FallbackWalDirectory = tempWal,
               SinkName = "primary-db",
               TimeProvider = clock,
               OnRetry = (_, attempt) => retryAttempts.Add(attempt),
               OnError = (_, _) => errorCount++,
               OnFallbackSpill = _ => spillCount++
            });

         primary.FailNextWrites(2);
         var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.recovered");
         await sink.WriteAsync(r1);

         await Assert.That(primary.Snapshot().Count).IsEqualTo(1);
         await Assert.That(retryAttempts.SequenceEqual([1, 2])).IsTrue();
         await Assert.That(sink.IsCircuitOpen).IsFalse();

         primary.AlwaysFail = true;

         var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "ev.spill.1");
         var r3 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "ev.spill.2");
         var r4 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), eventCode: "ev.spill.open");

         await sink.WriteAsync(r2);
         await Assert.That(sink.IsCircuitOpen).IsFalse();

         await sink.WriteBatchAsync([r3]);
         await Assert.That(sink.IsCircuitOpen).IsTrue();

         await sink.WriteAsync(r4);
         await sink.WriteBatchAsync([]);
         await sink.FlushAsync();

         await Assert.That(spillCount).IsEqualTo(3);
         await Assert.That(errorCount).IsGreaterThanOrEqualTo(6);

         clock.Advance(TimeSpan.FromSeconds(31));
         await Assert.That(sink.IsCircuitOpen).IsFalse();

         primary.AlwaysFail = false;

         var replayed = await sink.ReplayFallbackAsync();
         await Assert.That(replayed).IsEqualTo(3);
         await Assert.That(primary.Snapshot().Count).IsEqualTo(4);
         await Assert.That(await sink.ReplayFallbackAsync()).IsEqualTo(0);

         await sink.DisposeAsync();
         await sink.DisposeAsync();
         await Assert.That(async () => await sink.WriteAsync(r1)).Throws<ObjectDisposedException>();

         var strictPrimary = new ScriptedAuditSink { AlwaysFail = true };
         using var noWalSink = new ResilientAuditSink(
            strictPrimary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               TimeProvider = clock
            });

         await Assert.That(async () => await noWalSink.WriteAsync(r1)).Throws<IOException>();
         await Assert.That(async () => await noWalSink.WriteBatchAsync([r1])).Throws<InvalidOperationException>();
         await Assert.That(await noWalSink.ReplayFallbackAsync()).IsEqualTo(0);
      }
      finally
      {
         if (Directory.Exists(tempWal))
         {
            Directory.Delete(tempWal, recursive: true);
         }
      }
   }

   [Test]
   public async Task WebhookAuditSinkSignsPayloadsHandlesSingleBatchErrorsAndVerifiesSignatures()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);
      var endpoint = new Uri("https://siem.example.test/ingest");
      const string Secret = "webhook-shared-secret";

      var options = new WebhookAuditSinkOptions
      {
         Endpoint = endpoint,
         HmacSecret = Secret,
         TimeProvider = clock
      };

      options.Headers["Authorization"] = "Bearer token-123";

      using var sink = new WebhookAuditSink(options, client);

      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sec.alert.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "sec.alert.2");

      await sink.WriteAsync(r1);
      await sink.WriteBatchAsync([]);
      await sink.WriteBatchAsync([r1]);
      await sink.WriteBatchAsync([r1, r2]);

      await Assert.That(handler.Requests.Count).IsEqualTo(3);
      await Assert.That(handler.Requests[0].MediaType).IsEqualTo("application/json");
      await Assert.That(handler.Requests[1].MediaType).IsEqualTo("application/json");
      await Assert.That(handler.Requests[2].MediaType).IsEqualTo("application/x-ndjson");

      var firstReq = handler.Requests[0];
      await Assert.That(firstReq.Headers["Authorization"]).IsEqualTo("Bearer token-123");
      await Assert.That(firstReq.Headers["X-Beskar-Timestamp"]).IsEqualTo(clock.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

      var sigHeader = firstReq.Headers["X-Beskar-Signature"];
      var tsHeader = firstReq.Headers["X-Beskar-Timestamp"];
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, sigHeader, Secret, TimeSpan.FromMinutes(5), clock)).IsTrue();
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, sigHeader, "wrong-secret")).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, "bad-prefix", Secret)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, "sha256=1234", Secret)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, "sha256=" + new string('z', 64), Secret)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(firstReq.Body, tsHeader, null, Secret)).IsFalse();
      await Assert.That(WebhookAuditSink.VerifySignature(Encoding.UTF8.GetBytes("tampered"), tsHeader, sigHeader, Secret)).IsFalse();

      handler.StatusCode = HttpStatusCode.ServiceUnavailable;
      await Assert.That(async () => await sink.WriteAsync(r1)).Throws<HttpRequestException>();

      sink.Dispose();
      sink.Dispose();
      await Assert.That(async () => await sink.WriteAsync(r1)).Throws<ObjectDisposedException>();
      await Assert.That(() => new WebhookAuditSink(new WebhookAuditSinkOptions { Endpoint = null! })).Throws<ArgumentException>();
   }
}
