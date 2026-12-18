using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Example.SecurityOps.Alerts;
using Beskar.Audit.Example.SecurityOps.Events;
using Beskar.Audit.Generated;
using Beskar.Audit.Governance;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Streaming;
using Beskar.Audit.Telemetry;

using var metrics = new AuditMetrics();
var recordedMetricCount = 0L;
var alertMetricCount = 0L;
var capturedSpans = 0;

using var meterListener = new MeterListener();
meterListener.InstrumentPublished = (instrument, listener) =>
{
   if (instrument.Meter.Name == AuditMetrics.MeterName)
   {
      listener.EnableMeasurementEvents(instrument);
   }
};

meterListener.SetMeasurementEventCallback<long>((instrument, measurement, _, _) =>
{
   if (instrument.Name == "beskar.audit.recorded")
   {
      Interlocked.Add(ref recordedMetricCount, measurement);
   }
   else if (instrument.Name == "beskar.audit.alerts")
   {
      Interlocked.Add(ref alertMetricCount, measurement);
   }
});

meterListener.Start();

using var activityListener = new ActivityListener
{
   ShouldListenTo = static source => source.Name == AuditActivitySource.Name,
   Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
   ActivityStarted = _ => Interlocked.Increment(ref capturedSpans)
};

ActivitySource.AddActivityListener(activityListener);

var store = new InMemoryAuditSink();
using var liveStream = new AuditLiveStream(defaultSubscriberCapacity: 64);

var credStuffingRule = AuditThresholdRule.CredentialStuffing(
   ruleId: "cred-stuffing",
   name: "Credential Stuffing",
   failedLoginEventCode: LoginFailedEvent.EventCode,
   threshold: 4,
   window: TimeSpan.FromMinutes(1));

var privEscalationRule = new AuditThresholdRule(
   ruleId: "priv-escalation",
   name: "Rapid Privilege Escalation",
   predicate: static record => record.EventCode == PermissionGrantedEvent.EventCode,
   threshold: 3,
   window: TimeSpan.FromMinutes(1),
   groupBy: AuditRuleGroupBy.TargetInScope);

using var anomalyEngine = new AuditAnomalyEngine(
   rules: [credStuffingRule, privEscalationRule],
   alertHandlers: [new SocConsoleAlertHandler()],
   anomalyOutputSink: store,
   metrics: metrics);

var rootSink = new CompositeAuditSink(store, liveStream, anomalyEngine);
var recorder = new AuditRecorder(
   rootSink,
   new AuditRecorderOptions { EnableTracing = true },
   enrichers: [AuditAmbientContextEnricher.Instance],
   metrics: metrics);

Console.WriteLine("=== 1. Live Multi-Subscriber Stream + Real-Time Anomaly Detection ===");

using var streamCts = new CancellationTokenSource();
var socStreamEvents = new List<string>();
var alphaStreamEvents = new List<string>();

var socTask = Task.Run(async () =>
{
   try
   {
      await foreach (var item in liveStream.SubscribeAsync(minSeverity: AuditSeverity.Warning, ct: streamCts.Token))
      {
         socStreamEvents.Add(item.EventCode);
      }
   }
   catch (OperationCanceledException)
   {
   }
});

var alphaTask = Task.Run(async () =>
{
   try
   {
      await foreach (var item in liveStream.SubscribeAsync(scopeFilter: new AuditScopeKey("tenant", "alpha"), ct: streamCts.Token))
      {
         alphaStreamEvents.Add(item.EventCode);
      }
   }
   catch (OperationCanceledException)
   {
   }
});

using (AuditAmbientContext.Push(clientIp: "203.0.113.77"))
{
   for (var i = 1; i <= 4; i++)
   {
      await recorder.ForTenant("alpha").LoginFailedAsync("user-" + i.ToString(CultureInfo.InvariantCulture), "Bad password");
   }
}

await recorder.ForTenant("alpha").PermissionGrantedAsync("u-root", "u-bob", "billing.read");
await recorder.ForTenant("alpha").PermissionGrantedAsync("u-root", "u-bob", "billing.write");
await recorder.ForTenant("alpha").PermissionGrantedAsync("u-root", "u-bob", "iam.admin");
await recorder.ForTenant("beta").PermissionGrantedAsync("u-beta-admin", "u-carol", "docs.read");

await Task.Delay(30);
await streamCts.CancelAsync();
await Task.WhenAll(socTask, alphaTask);

var anomalyRecords = await store.CountAsync(new AuditQuery { EventCodes = [AuditAnomalyEngine.AnomalyEventCode] });

Console.WriteLine($"  Live SOC stream (Warning+): {socStreamEvents.Count.ToString(CultureInfo.InvariantCulture)} events; Live 'alpha' stream: {alphaStreamEvents.Count.ToString(CultureInfo.InvariantCulture)} events.");
Console.WriteLine($"  Auto-persisted '{AuditAnomalyEngine.AnomalyEventCode}' records: {anomalyRecords.ToString(CultureInfo.InvariantCulture)}.");

Console.WriteLine();
Console.WriteLine("=== 2. SOC 2 / HIPAA Governance: Tenant Isolation + Meta-Auditing Reads ===");

var alphaGovernedReader = store
   .ForScope("tenant", "alpha")
   .WithReadAuditing(recorder, static () => "auditor-jane");

var crossTenantQuery = await alphaGovernedReader.QueryPageAsync(new AuditQuery
{
   ScopeType = "tenant",
   ScopeId = "beta"
});

var metaAuditPage = await store.QueryPageAsync(new AuditQuery
{
   ScopeType = "audit_access",
   EventCodes = ["audit.log.queried"]
});

Console.WriteLine($"  Attempted cross-tenant read for 'beta' via 'alpha' scoped reader -> returned {crossTenantQuery.Items.Count.ToString(CultureInfo.InvariantCulture)} record(s), all in scope '{crossTenantQuery.Items[0].ScopeId}'.");
Console.WriteLine($"  Meta-audit recorded read access: actor='{metaAuditPage.Items[0].ActorId}', event='{metaAuditPage.Items[0].EventCode}', extra={metaAuditPage.Items[0].PayloadJson}");

Console.WriteLine();
Console.WriteLine("=== 3. Built-In OpenTelemetry Metrics & Distributed Tracing ===");

Console.WriteLine(string.Create(
   CultureInfo.InvariantCulture,
   $"  OTel Meter: recorded={recordedMetricCount}, alerts={alertMetricCount} | ActivitySource spans captured={capturedSpans}."));
