using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Streaming;

public sealed class StreamingAndAnomalyTests
{
   [Test]
   public async Task LiveStreamFiltersDropsOldestUnderBackpressureAndCleansUpOnCancelOrDispose()
   {
      var clock = new DeterministicTimeProvider();
      using var stream = new AuditLiveStream(defaultSubscriberCapacity: 2);
      using var cts = new CancellationTokenSource();

      var subscription = stream.SubscribeAsync(
         scopeFilter: new AuditScopeKey("guild", "g-1"),
         minSeverity: AuditSeverity.Warning,
         bufferCapacity: 2,
         ct: cts.Token);

      await Assert.That(stream.SubscriberCount).IsEqualTo(1);

      var r1 = CreateRecord(clock, "guild", "g-1", "ev.1", AuditSeverity.Info);
      var r2 = CreateRecord(clock, "guild", "g-2", "ev.2", AuditSeverity.Critical);
      var r3 = CreateRecord(clock, "guild", "g-1", "ev.3", AuditSeverity.Warning);
      var r4 = CreateRecord(clock, "guild", "g-1", "ev.4", AuditSeverity.Critical);
      var r5 = CreateRecord(clock, "guild", "g-1", "ev.5", AuditSeverity.Security);

      await stream.WriteAsync(r1);
      await stream.WriteBatchAsync([r2, r3, r4, r5]);

      var received = new List<string>();
      var enumerator = subscription.GetAsyncEnumerator(cts.Token);

      await Assert.That(await enumerator.MoveNextAsync()).IsTrue();
      received.Add(enumerator.Current.EventCode);
      await Assert.That(await enumerator.MoveNextAsync()).IsTrue();
      received.Add(enumerator.Current.EventCode);

      await enumerator.DisposeAsync();

      await Assert.That(received.SequenceEqual(["ev.4", "ev.5"])).IsTrue();
      await Assert.That(stream.SubscriberCount).IsEqualTo(0);

      stream.Dispose();
      stream.Dispose();

      var afterDisposeCount = 0;

      await foreach (var _ in stream.SubscribeAsync())
      {
         afterDisposeCount++;
      }

      await Assert.That(afterDisposeCount).IsEqualTo(0);
   }

   [Test]
   public async Task AnomalyEngineEvaluatesThresholdRulesCooldownsRingBufferAndErrorIsolation()
   {
      var clock = new DeterministicTimeProvider();
      var outputSink = new InMemoryAuditSink();
      var goodHandler = new RecordingAlertHandler();
      var badHandler = new RecordingAlertHandler(throwOnHandle: true);
      var errors = new List<Exception>();

      var antiNuke = AuditThresholdRule.AntiNuke(
         "anti-nuke",
         "Mass Deletion",
         ["channel.delete"],
         threshold: 3,
         window: TimeSpan.FromSeconds(30),
         cooldown: TimeSpan.FromSeconds(60));

      var credentialStuffing = AuditThresholdRule.CredentialStuffing(
         "cred-stuff",
         "Brute Force",
         "auth.failed",
         threshold: 2,
         window: TimeSpan.FromSeconds(10),
         cooldown: TimeSpan.FromSeconds(20));

      var globalRule = new AuditThresholdRule(
         "global-burst",
         "Global Burst",
         static r => r.EventCode == "system.panic",
         threshold: 1,
         window: TimeSpan.FromSeconds(10),
         groupBy: AuditRuleGroupBy.Global,
         cooldown: TimeSpan.Zero);

      var actorGlobalRule = new AuditThresholdRule(
         "actor-global",
         "Actor Global",
         static r => r.EventCode == "actor.ping",
         threshold: 1,
         window: TimeSpan.FromSeconds(10),
         groupBy: AuditRuleGroupBy.ActorGlobal,
         cooldown: TimeSpan.Zero);

      var scopeRule = new AuditThresholdRule(
         "scope-rule",
         "Scope Rule",
         static r => r.EventCode == "scope.ping",
         threshold: 1,
         window: TimeSpan.FromSeconds(10),
         groupBy: AuditRuleGroupBy.Scope,
         cooldown: TimeSpan.Zero);

      var targetRule = new AuditThresholdRule(
         "target-rule",
         "Target Rule",
         static r => r.EventCode == "target.ping",
         threshold: 1,
         window: TimeSpan.FromSeconds(10),
         groupBy: AuditRuleGroupBy.TargetInScope,
         cooldown: TimeSpan.Zero);

      using var engine = new AuditAnomalyEngine(
         rules: [antiNuke, credentialStuffing, globalRule, actorGlobalRule, scopeRule, targetRule],
         alertHandlers: [badHandler, goodHandler],
         anomalyOutputSink: outputSink,
         timeProvider: clock,
         onHandlerError: errors.Add,
         maxRecentAlerts: 3);

      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      clock.Advance(TimeSpan.FromSeconds(5));
      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(5));
      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);
      await Assert.That(goodHandler.Alerts.Count).IsEqualTo(1);
      await Assert.That(errors.Count).IsEqualTo(1);
      await Assert.That(outputSink.Count).IsEqualTo(1);

      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", AuditAnomalyEngine.AnomalyEventCode, AuditSeverity.Security, actorId: "rogue"));
      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);

      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      await engine.WriteAsync(CreateRecord(clock, "guild", "g-1", "channel.delete", AuditSeverity.Warning, actorId: "rogue"));
      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);

      await engine.WriteAsync(CreateRecord(clock, "auth", "a-1", "auth.failed", AuditSeverity.Notice, clientIp: "198.51.100.9"));
      await engine.WriteAsync(CreateRecord(clock, "auth", "a-1", "auth.failed", AuditSeverity.Notice, clientIp: "198.51.100.9"));
      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(2);

      await engine.WriteAsync(CreateRecord(clock, "sys", "s-1", "system.panic", AuditSeverity.Critical));
      await engine.WriteAsync(CreateRecord(clock, "sys", "s-1", "actor.ping", AuditSeverity.Info, actorId: "u-1"));
      await engine.WriteAsync(CreateRecord(clock, "sys", "s-1", "scope.ping", AuditSeverity.Info));
      await engine.WriteAsync(CreateRecord(clock, "sys", "s-1", "target.ping", AuditSeverity.Info, targetId: "t-1"));

      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(6);
      await Assert.That(engine.RecentAlerts.Count).IsEqualTo(3);

      engine.Dispose();
      await Assert.That(engine.RecentAlerts.Count).IsEqualTo(0);

      await Assert.That(() => new AuditThresholdRule("r", "n", static _ => true, 0, TimeSpan.FromSeconds(1)))
         .Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => new AuditThresholdRule("r", "n", static _ => true, 1, TimeSpan.Zero))
         .Throws<ArgumentOutOfRangeException>();
   }

   private static AuditRecord CreateRecord(
      DeterministicTimeProvider clock,
      string scopeType,
      string scopeId,
      string eventCode,
      AuditSeverity severity,
      string? actorId = null,
      string? targetId = null,
      string? clientIp = null)
      => new()
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = eventCode,
         EventVersion = 1,
         Category = "test",
         Severity = severity,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         ClientIp = clientIp,
         PayloadJson = "{}"
      };
}
