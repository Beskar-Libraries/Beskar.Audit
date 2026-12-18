using System.Net;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Resilience;

public sealed class ResilienceAndWebhookEdgeTests
{
   [Test]
   [Timeout(10_000)]
   public async Task ReplayFallbackAsyncPreservesRecordsSpilledConcurrentlyDuringReplay(CancellationToken ct)
   {
      var tempWal = Path.Combine(Path.GetTempPath(), "beskar-audit-wal-race-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var primary = new ScriptedAuditSink { AlwaysFail = true };

         await using var sink = new ResilientAuditSink(
            primary,
            new ResilientAuditSinkOptions
            {
               MaxRetries = 0,
               BaseRetryDelay = TimeSpan.Zero,
               CircuitBreakerFailureThreshold = 1,
               CircuitBreakerOpenDuration = TimeSpan.FromMinutes(5),
               FallbackWalDirectory = tempWal,
               TimeProvider = clock
            });

         var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "wal.first");
         await sink.WriteAsync(r1, ct);

         await Assert.That(sink.IsCircuitOpen).IsTrue();

         primary.AlwaysFail = false;
         var replayEnteredPrimary = primary.EnableWriteGate();

         var replayTask = sink.ReplayFallbackAsync(ct).AsTask();
         await replayEnteredPrimary.WaitAsync(TimeSpan.FromSeconds(3), ct);

         var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "wal.concurrent.spill");
         await sink.WriteAsync(r2, ct);

         primary.ReleaseWriteGate();
         await replayTask;

         await sink.ReplayFallbackAsync(ct);

         var deliveredCodes = primary.Snapshot().Select(static r => r.EventCode).ToArray();

         await Assert.That(deliveredCodes).Contains("wal.first");
         await Assert.That(deliveredCodes).Contains("wal.concurrent.spill");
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
   public async Task WebhookSignatureAuthenticatesTimestampHeaderAgainstReplay()
   {
      var clock = new DeterministicTimeProvider();
      using var handler = new CapturingHttpMessageHandler(HttpStatusCode.OK);
      using var client = new HttpClient(handler);

      using var sink = new WebhookAuditSink(
         new WebhookAuditSinkOptions
         {
            Endpoint = new Uri("https://siem.example.test/ingest"),
            HmacSecret = "webhook-replay-test-secret",
            TimeProvider = clock
         },
         client);

      var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sec.replay.check");

      await sink.WriteAsync(record);
      clock.Advance(TimeSpan.FromMinutes(10));
      await sink.WriteAsync(record);

      await Assert.That(handler.Requests.Count).IsEqualTo(2);
      await Assert.That(handler.Requests[0].Headers["X-Beskar-Timestamp"])
         .IsNotEqualTo(handler.Requests[1].Headers["X-Beskar-Timestamp"]);
      await Assert.That(handler.Requests[0].Headers["X-Beskar-Signature"])
         .IsNotEqualTo(handler.Requests[1].Headers["X-Beskar-Signature"]);
   }

   [Test]
   public async Task WebhookAuditSinkRejectsRelativeAndNonHttpEndpoints()
   {
      await Assert.That(() => new WebhookAuditSink(new Uri("/relative/path", UriKind.Relative)))
         .Throws<ArgumentException>();
      await Assert.That(() => new WebhookAuditSink(new Uri("file:///tmp/audit.log")))
         .Throws<ArgumentException>();
   }
}
