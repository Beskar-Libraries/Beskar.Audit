using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Streaming;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Streaming;

public sealed class StreamingAndAnomalyEdgeTests
{
   private static AuditRecord CreateRecord(
      DateTimeOffset ts,
      string eventCode,
      string? scopeType = "tenant",
      string? scopeId = "t-1",
      string? actorId = "actor-1",
      string? targetId = "target-1",
      string? clientIp = "198.51.100.1")
      => new()
      {
         Id = AuditRecordId.NewId(ts),
         OccurredAtUtc = ts,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "sec",
         Severity = AuditSeverity.Warning,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         ClientIp = clientIp
      };

   [Test]
   public async Task ThresholdRuleSlidingWindowExpiresOldTimestampsBeforeCounting()
   {
      var clock = new DeterministicTimeProvider();
      var rule = new AuditThresholdRule(
         "r-win",
         "Window Rule",
         static r => r.EventCode == "sec.hit",
         threshold: 3,
         window: TimeSpan.FromSeconds(10),
         groupBy: AuditRuleGroupBy.ActorInScope,
         cooldown: TimeSpan.FromSeconds(30));

      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.hit"), clock.GetUtcNow())).IsNull();

      clock.Advance(TimeSpan.FromSeconds(5));
      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.hit"), clock.GetUtcNow())).IsNull();

      clock.Advance(TimeSpan.FromSeconds(6));
      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.hit"), clock.GetUtcNow())).IsNull();

      clock.Advance(TimeSpan.FromSeconds(2));
      var alert = rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.hit"), clock.GetUtcNow());

      await Assert.That(alert).IsNotNull();
      await Assert.That(alert!.MatchCount).IsEqualTo(3);
   }

   [Test]
   public async Task ThresholdRuleCooldownExpiresAndReTriggersOnSubsequentBurst()
   {
      var clock = new DeterministicTimeProvider();
      var rule = new AuditThresholdRule(
         "r-cd",
         "Cooldown Rule",
         static r => r.EventCode == "sec.burst",
         threshold: 2,
         window: TimeSpan.FromSeconds(30),
         groupBy: AuditRuleGroupBy.ActorInScope,
         cooldown: TimeSpan.FromSeconds(60));

      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow())).IsNull();
      var first = rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow());
      await Assert.That(first).IsNotNull();

      clock.Advance(TimeSpan.FromSeconds(59));
      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow())).IsNull();
      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow())).IsNull();

      clock.Advance(TimeSpan.FromSeconds(1));
      await Assert.That(rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow())).IsNull();
      var second = rule.Evaluate(CreateRecord(clock.GetUtcNow(), "sec.burst"), clock.GetUtcNow());

      await Assert.That(second).IsNotNull();
   }

   [Test]
   public async Task ThresholdRuleIgnoresRecordsWithMissingGroupKeyFields()
   {
      var now = new DateTimeOffset(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

      var actorRule = new AuditThresholdRule("r1", "A", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.ActorInScope);
      var actorGlobalRule = new AuditThresholdRule("r2", "AG", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.ActorGlobal);
      var ipRule = new AuditThresholdRule("r3", "IP", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.ClientIp);
      var targetRule = new AuditThresholdRule("r4", "T", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.TargetInScope);

      await Assert.That(actorRule.Evaluate(CreateRecord(now, "e", actorId: null), now)).IsNull();
      await Assert.That(actorGlobalRule.Evaluate(CreateRecord(now, "e", actorId: string.Empty), now)).IsNull();
      await Assert.That(ipRule.Evaluate(CreateRecord(now, "e", clientIp: null), now)).IsNull();
      await Assert.That(targetRule.Evaluate(CreateRecord(now, "e", targetId: null), now)).IsNull();
   }

   [Test]
   public async Task ThresholdRuleDistinguishesActorInScopeFromActorGlobal()
   {
      var now = new DateTimeOffset(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

      var scopedRule = new AuditThresholdRule("r-scoped", "Scoped", static _ => true, 2, TimeSpan.FromSeconds(30), AuditRuleGroupBy.ActorInScope);
      var globalRule = new AuditThresholdRule("r-global", "Global", static _ => true, 2, TimeSpan.FromSeconds(30), AuditRuleGroupBy.ActorGlobal);

      var recScope1 = CreateRecord(now, "e", scopeId: "t-1", actorId: "same-user");
      var recScope2 = CreateRecord(now, "e", scopeId: "t-2", actorId: "same-user");

      await Assert.That(scopedRule.Evaluate(recScope1, now)).IsNull();
      await Assert.That(scopedRule.Evaluate(recScope2, now)).IsNull();

      await Assert.That(globalRule.Evaluate(recScope1, now)).IsNull();
      await Assert.That(globalRule.Evaluate(recScope2, now)).IsNotNull();
   }

   [Test]
   public async Task AnomalyEngineIsolatesThrowingOutputSinkViaOnHandlerError()
   {
      var clock = new DeterministicTimeProvider();
      var capturedErrors = new List<Exception>();
      var failingOutputSink = new CustomCallbackSink(onWrite: static (_, _) => throw new IOException("anomaly sink down"));
      var rule = new AuditThresholdRule("r-out", "Out", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.Global, TimeSpan.Zero);

      using var engine = new AuditAnomalyEngine(
         [rule],
         anomalyOutputSink: failingOutputSink,
         timeProvider: clock,
         onHandlerError: capturedErrors.Add);

      await engine.WriteAsync(CreateRecord(clock.GetUtcNow(), "bad.ev"));

      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);
      await Assert.That(capturedErrors.Count).IsEqualTo(1);
      await Assert.That(capturedErrors[0]).IsTypeOf<IOException>();
   }

   [Test]
   public async Task AnomalyEngineWithZeroMaxRecentAlertsDisablesRingBufferWhileStillAlerting()
   {
      var clock = new DeterministicTimeProvider();
      var handler = new RecordingAlertHandler();
      var rule = new AuditThresholdRule("r-zero", "Zero", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.Global, TimeSpan.Zero);

      using var engine = new AuditAnomalyEngine([rule], [handler], timeProvider: clock, maxRecentAlerts: 0);

      await engine.WriteAsync(CreateRecord(clock.GetUtcNow(), "ev.1"));

      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);
      await Assert.That(handler.Alerts.Count).IsEqualTo(1);
      await Assert.That(engine.RecentAlerts.Count).IsEqualTo(0);
   }

   [Test]
   public async Task AnomalyEngineIgnoresWritesAfterDisposeAndPreservesRingBufferWrapOrder()
   {
      var clock = new DeterministicTimeProvider();
      var rule = new AuditThresholdRule("r-ring", "Ring", static _ => true, 1, TimeSpan.FromSeconds(10), AuditRuleGroupBy.Global, TimeSpan.Zero);

      var engine = new AuditAnomalyEngine([rule], timeProvider: clock, maxRecentAlerts: 3);

      for (var i = 1; i <= 5; i++)
      {
         clock.Advance(TimeSpan.FromSeconds(1));
         await engine.WriteAsync(CreateRecord(clock.GetUtcNow(), $"ev.{i}"));
      }

      var recent = engine.RecentAlerts;

      await Assert.That(recent.Count).IsEqualTo(3);
      await Assert.That(recent[0].TriggeringRecord.EventCode).IsEqualTo("ev.3");
      await Assert.That(recent[1].TriggeringRecord.EventCode).IsEqualTo("ev.4");
      await Assert.That(recent[2].TriggeringRecord.EventCode).IsEqualTo("ev.5");

      engine.Dispose();
      engine.Dispose();

      await engine.WriteAsync(CreateRecord(clock.GetUtcNow(), "ev.6"));

      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(5);
      await Assert.That(engine.RecentAlerts.Count).IsEqualTo(0);
   }

   [Test]
   public async Task DelegateAuditAlertHandlerAndRuleFactoriesValidateArguments()
   {
      await Assert.That(() => new DelegateAuditAlertHandler(null!)).Throws<ArgumentNullException>();

      var handler = new DelegateAuditAlertHandler(static (_, _) => ValueTask.CompletedTask);
      await Assert.That(async () => await handler.HandleAsync(null!)).Throws<ArgumentNullException>();

      await Assert.That(() => AuditThresholdRule.AntiNuke("r", "n", null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditThresholdRule.CredentialStuffing("r", "n", "   ")).Throws<ArgumentException>();
      await Assert.That(() => new AuditThresholdRule("   ", "n", static _ => true, 1, TimeSpan.FromSeconds(1))).Throws<ArgumentException>();
      await Assert.That(() => new AuditThresholdRule("r", "   ", static _ => true, 1, TimeSpan.FromSeconds(1))).Throws<ArgumentException>();
      await Assert.That(() => new AuditThresholdRule("r", "n", null!, 1, TimeSpan.FromSeconds(1))).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task LiveStreamWriteBatchAsyncValidatesNullArgumentsAndIgnoresDisposedPublish()
   {
      var clock = new DeterministicTimeProvider();
      var stream = new AuditLiveStream();
      var sub = stream.SubscribeAsync();

      await Assert.That(() => stream.Publish(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await stream.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await stream.WriteBatchAsync([CreateRecord(clock.GetUtcNow(), "ok"), null!]))
         .Throws<ArgumentNullException>();

      stream.Dispose();
      stream.Publish(CreateRecord(clock.GetUtcNow(), "ignored"));
      await stream.WriteBatchAsync([CreateRecord(clock.GetUtcNow(), "ignored")]);

      var count = 0;

      await foreach (var _ in sub)
      {
         count++;
      }

      await Assert.That(count).IsEqualTo(0);
   }
}
