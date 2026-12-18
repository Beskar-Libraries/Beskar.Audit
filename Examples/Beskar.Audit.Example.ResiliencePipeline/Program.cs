using System.Globalization;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Example.ResiliencePipeline.Events;
using Beskar.Audit.Example.ResiliencePipeline.Infrastructure;
using Beskar.Audit.Generated;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Sinks.Shaping;

// Demo secret only — load from a secret vault or KMS in production.
const string WebhookSecret = "siem-shared-hmac-secret-2026";
var walDirectory = Path.Combine(Path.GetTempPath(), "beskar-example-wal-" + Guid.NewGuid().ToString("N"));

try
{
   var clock = new SimulatedClock();
   var archiveSink = new InMemoryAuditSink();

   Console.WriteLine("=== 1. Burst Deduplication (Coalescing 500 Identical Repeats) ===");

   await using var dedupSink = new BurstDeduplicatingAuditSink(
      archiveSink,
      new BurstDeduplicatingAuditSinkOptions
      {
         Window = TimeSpan.FromSeconds(5),
         BypassMinSeverity = AuditSeverity.Warning,
         TimeProvider = clock
      });

   var dedupRecorder = new AuditRecorder(dedupSink, new AuditRecorderOptions { TimeProvider = clock });

   for (var i = 0; i < 500; i++)
   {
      await dedupRecorder.ForCluster("eu-west").CacheMissAsync("session:hot-key");
      clock.Advance(TimeSpan.FromMilliseconds(5));
   }

   await dedupSink.FlushAsync();

   Console.WriteLine($"  Sent 500 identical Trace events -> stored only {archiveSink.Count.ToString(CultureInfo.InvariantCulture)} records (coalesced={dedupSink.TotalCoalesced.ToString(CultureInfo.InvariantCulture)}).");
   Console.WriteLine($"  Summary message: {archiveSink.Snapshot()[^1].Message}");

   Console.WriteLine();
   Console.WriteLine("=== 2. Deterministic Trace-Consistent Sampling (100% Notice+, ~25% Trace) ===");

   var sampledStore = new InMemoryAuditSink();
   var samplingOptions = new SamplingAuditSinkOptions
   {
      AlwaysKeepMinSeverity = AuditSeverity.Notice,
      DefaultSampleRate = 0.25,
      DeterministicKeySelector = static record => record.TraceId
   };

   var samplingSink = new SamplingAuditSink(sampledStore, samplingOptions);
   var samplingRecorder = new AuditRecorder(
      samplingSink,
      new AuditRecorderOptions { TimeProvider = clock },
      enrichers: [AuditAmbientContextEnricher.Instance]);

   for (var trace = 1; trace <= 20; trace++)
   {
      using (AuditAmbientContext.Push(traceId: "trace-" + trace.ToString(CultureInfo.InvariantCulture)))
      {
         for (var step = 0; step < 5; step++)
         {
            await samplingRecorder.ForCluster("eu-west").CacheMissAsync("k-" + step.ToString(CultureInfo.InvariantCulture));
         }
      }
   }

   for (var i = 0; i < 4; i++)
   {
      await samplingRecorder.ForCluster("eu-west").FirewallBlockedAsync("waf-bot", "rate-limit", "Burst threshold");
   }

   var traceCounts = sampledStore.Snapshot()
      .Where(static r => r.EventCode == CacheMissEvent.EventCode)
      .GroupBy(static r => r.TraceId)
      .Select(static g => g.Count())
      .ToArray();

   Console.WriteLine($"  Sent 100 Trace + 4 Warning -> kept={samplingSink.TotalKept.ToString(CultureInfo.InvariantCulture)}, sampledOut={samplingSink.TotalSampledOut.ToString(CultureInfo.InvariantCulture)}.");
   Console.WriteLine($"  Events per kept TraceId (all-or-nothing 5/5): [{string.Join(", ", traceCounts)}]");

   Console.WriteLine();
   Console.WriteLine("=== 3. Filtered SIEM Routing + Signed HMAC-SHA256 Webhook + Disk WAL Failover ===");

   using var siemHandler = new SimulatedSiemHandler(WebhookSecret);
   using var httpClient = new HttpClient(siemHandler, disposeHandler: false);
   using var webhookSink = new WebhookAuditSink(
      new WebhookAuditSinkOptions
      {
         Endpoint = new Uri("https://siem.beskar.internal/v1/ingest"),
         HmacSecret = WebhookSecret,
         TimeProvider = clock
      },
      httpClient);

   var retriesObserved = 0;
   var walSpills = 0;

   await using var resilientWebhook = new ResilientAuditSink(
      webhookSink,
      new ResilientAuditSinkOptions
      {
         MaxRetries = 2,
         BaseRetryDelay = TimeSpan.Zero,
         CircuitBreakerFailureThreshold = 2,
         CircuitBreakerOpenDuration = TimeSpan.FromSeconds(30),
         FallbackWalDirectory = walDirectory,
         SinkName = "siem-webhook",
         TimeProvider = clock,
         OnRetry = (_, _) => retriesObserved++,
         OnFallbackSpill = _ => walSpills++
      });

   var siemPipeline = new FilteredAuditSink(resilientWebhook, AuditFilters.MinSeverity(AuditSeverity.Warning));
   var secRecorder = new AuditRecorder(siemPipeline, new AuditRecorderOptions { TimeProvider = clock });

   await secRecorder.ForCluster("eu-west").CacheMissAsync("ignored-by-siem-filter");
   await secRecorder.ForCluster("eu-west").FirewallBlockedAsync("waf-1", "sqli-guard", "SQL injection probe");

   Console.WriteLine($"  Healthy SIEM: verified HTTP deliveries={siemHandler.VerifiedDeliveries.ToString(CultureInfo.InvariantCulture)} (Trace event filtered out).");

   siemHandler.IsOutage = true;

   for (var i = 1; i <= 4; i++)
   {
      await secRecorder.ForCluster("eu-west").FirewallBlockedAsync("waf-1", "ddos-shield", "Outage event #" + i.ToString(CultureInfo.InvariantCulture));
   }

   Console.WriteLine($"  During outage: circuitOpen={resilientWebhook.IsCircuitOpen}, retries={retriesObserved.ToString(CultureInfo.InvariantCulture)}, spilledToDiskWal={walSpills.ToString(CultureInfo.InvariantCulture)} (0 data loss!).");

   siemHandler.IsOutage = false;
   clock.Advance(TimeSpan.FromSeconds(31));

   var replayed = await resilientWebhook.ReplayFallbackAsync();

   Console.WriteLine($"  After recovery: replayed {replayed.ToString(CultureInfo.InvariantCulture)} WAL records -> total HMAC-verified SIEM lines={siemHandler.VerifiedLinesReceived.ToString(CultureInfo.InvariantCulture)}, circuitOpen={resilientWebhook.IsCircuitOpen}.");
}
finally
{
   if (Directory.Exists(walDirectory))
   {
      Directory.Delete(walDirectory, recursive: true);
   }
}
