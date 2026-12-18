using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Routing;

public sealed class RoutingSinksTests
{
   [Test]
   public async Task AuditFiltersComposeAllPredicatesCorrectly()
   {
      var clock = new DeterministicTimeProvider();
      var record = TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "security.login.failed",
         category: "Security",
         severity: AuditSeverity.Warning,
         scopeType: "Guild",
         scopeId: "g-7");

      await Assert.That(AuditFilters.MinSeverity(AuditSeverity.Warning)(record)).IsTrue();
      await Assert.That(AuditFilters.MinSeverity(AuditSeverity.Critical)(record)).IsFalse();
      await Assert.That(AuditFilters.Category("security")(record)).IsTrue();
      await Assert.That(AuditFilters.ScopeType("guild")(record)).IsTrue();
      await Assert.That(AuditFilters.Scope(new AuditScopeKey("Guild", "g-7"))(record)).IsTrue();
      await Assert.That(AuditFilters.Scope(new AuditScopeKey("guild", "g-7"))(record)).IsFalse();
      await Assert.That(AuditFilters.EventCode("security.login.failed")(record)).IsTrue();
      await Assert.That(AuditFilters.EventCodePrefix("security.")(record)).IsTrue();
      await Assert.That(AuditFilters.Not(AuditFilters.EventCode("other"))(record)).IsTrue();

      var andPred = AuditFilters.And(AuditFilters.Category("security"), AuditFilters.MinSeverity(AuditSeverity.Warning));
      var orPred = AuditFilters.Or(AuditFilters.EventCode("nope"), AuditFilters.EventCodePrefix("security."));

      await Assert.That(andPred(record)).IsTrue();
      await Assert.That(orPred(record)).IsTrue();
      await Assert.That(AuditFilters.Or(AuditFilters.EventCode("nope"))(record)).IsFalse();
      await Assert.That(AuditFilters.And(AuditFilters.Category("security"), AuditFilters.EventCode("nope"))(record)).IsFalse();
   }

   [Test]
   public async Task FilteredAuditSinkHandlesAllSingleAndBatchSliceEdges()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var filtered = new FilteredAuditSink(inner, AuditFilters.MinSeverity(AuditSeverity.Warning));

      var low1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "low.1", severity: AuditSeverity.Info);
      var low2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "low.2", severity: AuditSeverity.Trace);
      var high1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "high.1", severity: AuditSeverity.Warning);
      var high2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "high.2", severity: AuditSeverity.Security);

      await filtered.WriteAsync(low1);
      await filtered.WriteAsync(high1);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);

      await filtered.WriteBatchAsync([]);
      await filtered.WriteBatchAsync([low1, low2]);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);

      await filtered.WriteBatchAsync([high1, high2]);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(3);

      await filtered.WriteBatchAsync([high1, low1, high2]);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(5);

      await filtered.WriteBatchAsync([low1, high1, low2, high2]);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(7);
      await Assert.That(inner.Snapshot()[^2].EventCode).IsEqualTo("high.1");
      await Assert.That(inner.Snapshot()[^1].EventCode).IsEqualTo("high.2");

      await filtered.FlushAsync();
      await Assert.That(inner.FlushCount).IsEqualTo(1);
   }

   [Test]
   public async Task CompositeAuditSinkEnforcesThrowIgnoreAndFallbackFailurePolicies()
   {
      var clock = new DeterministicTimeProvider();
      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.2");

      var throwing = new ScriptedAuditSink { AlwaysFail = true };
      var healthy = new ScriptedAuditSink();
      var fallback = new ScriptedAuditSink();

      var strict = new CompositeAuditSink(throwing, healthy);
      await Assert.That(async () => await strict.WriteAsync(r1)).Throws<IOException>();
      await Assert.That(async () => await strict.WriteBatchAsync([r1])).Throws<IOException>();
      await strict.WriteBatchAsync([]);

      var errors = new List<Exception>();
      var ignoreComposite = new CompositeAuditSink(
         [throwing, healthy],
         AuditFailurePolicy.Ignore,
         onError: (ex, _) => errors.Add(ex));

      await ignoreComposite.WriteAsync(r1);
      await ignoreComposite.WriteBatchAsync([r1, r2]);
      await Assert.That(healthy.Snapshot().Count).IsEqualTo(3);
      await Assert.That(errors.Count).IsEqualTo(2);

      var fallbackComposite = new CompositeAuditSink(
         [throwing, healthy],
         AuditFailurePolicy.Fallback,
         fallbackSink: fallback,
         onError: (ex, _) => errors.Add(ex));

      await fallbackComposite.WriteAsync(r1);
      await fallbackComposite.WriteBatchAsync([r1, r2]);
      await fallbackComposite.FlushAsync();

      await Assert.That(fallback.Snapshot().Count).IsEqualTo(3);
      await Assert.That(healthy.FlushCount).IsEqualTo(1);
      await Assert.That(fallback.FlushCount).IsEqualTo(1);
   }
}
