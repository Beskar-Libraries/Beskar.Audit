using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Routing;

public sealed class CompositeAndFilteredSinkTests
{
   [Test]
   public async Task CompositeAuditSinkPropagatesCallerCancellationUnderIgnorePolicy()
   {
      var clock = new DeterministicTimeProvider();
      var onErrorCount = 0;
      var secondSink = new InMemoryAuditSink();
      var cancellableSink = new DelegateAuditSink(static (_, token) =>
      {
         token.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });

      var composite = new CompositeAuditSink(
         [cancellableSink, secondSink],
         AuditFailurePolicy.Ignore,
         onError: (_, _) => Interlocked.Increment(ref onErrorCount));

      using var cts = new CancellationTokenSource();
      await cts.CancelAsync();

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await composite.WriteAsync(record, cts.Token)).Throws<OperationCanceledException>();
      await Assert.That(async () => await composite.WriteBatchAsync([record], cts.Token)).Throws<OperationCanceledException>();

      await Assert.That(Volatile.Read(ref onErrorCount)).IsEqualTo(0);
      await Assert.That(secondSink.Count).IsEqualTo(0);
   }

   [Test]
   public async Task CompositeAuditSinkPropagatesCallerCancellationUnderFallbackPolicy()
   {
      var clock = new DeterministicTimeProvider();
      var onErrorCount = 0;
      var fallback = new InMemoryAuditSink();
      var cancellableSink = new DelegateAuditSink(static (_, token) =>
      {
         token.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });

      var composite = new CompositeAuditSink(
         [cancellableSink],
         AuditFailurePolicy.Fallback,
         fallbackSink: fallback,
         onError: (_, _) => Interlocked.Increment(ref onErrorCount));

      using var cts = new CancellationTokenSource();
      await cts.CancelAsync();

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await composite.WriteAsync(record, cts.Token)).Throws<OperationCanceledException>();
      await Assert.That(async () => await composite.WriteBatchAsync([record], cts.Token)).Throws<OperationCanceledException>();

      await Assert.That(Volatile.Read(ref onErrorCount)).IsEqualTo(0);
      await Assert.That(fallback.Count).IsEqualTo(0);
   }

   [Test]
   public async Task CompositeAuditSinkRoutesInternalTimeoutOnWriteBatchAsyncToFallback()
   {
      var clock = new DeterministicTimeProvider();
      var fallback = new InMemoryAuditSink();
      var composite = new CompositeAuditSink(
         [new TimeoutThrowingAuditSink()],
         AuditFailurePolicy.Fallback,
         fallbackSink: fallback);

      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "to.1");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "to.2");

      await composite.WriteBatchAsync([r1, r2]);

      await Assert.That(fallback.Count).IsEqualTo(2);
   }

   [Test]
   public async Task CompositeAuditSinkFallbackPolicyWithNullFallbackInvokesOnErrorAndContinues()
   {
      var clock = new DeterministicTimeProvider();
      var failing = new ScriptedAuditSink { AlwaysFail = true };
      var healthy = new InMemoryAuditSink();
      var reportedSinks = new List<IAuditSink>();

      var composite = new CompositeAuditSink(
         [failing, healthy],
         AuditFailurePolicy.Fallback,
         fallbackSink: null,
         onError: (_, sink) => reportedSinks.Add(sink));

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await composite.WriteAsync(record);
      await composite.WriteBatchAsync([record]);

      await Assert.That(healthy.Count).IsEqualTo(2);
      await Assert.That(reportedSinks.Count).IsEqualTo(2);
      await Assert.That(ReferenceEquals(reportedSinks[0], failing)).IsTrue();
      await Assert.That(ReferenceEquals(reportedSinks[1], failing)).IsTrue();
   }

   [Test]
   public async Task CompositeAuditSinkPropagatesExceptionWhenFallbackSinkThrows()
   {
      var clock = new DeterministicTimeProvider();
      var failingPrimary = new ScriptedAuditSink { AlwaysFail = true };
      var failingFallback = new DelegateAuditSink((_, _) => throw new InvalidOperationException("Fallback failed."));

      var composite = new CompositeAuditSink(
         [failingPrimary],
         AuditFailurePolicy.Fallback,
         fallbackSink: failingFallback);

      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await composite.WriteAsync(record)).Throws<InvalidOperationException>();
      await Assert.That(async () => await composite.WriteBatchAsync([record])).Throws<InvalidOperationException>();
   }

   [Test]
   public async Task CompositeAuditSinkPassesExactFailingSinkInstanceToOnError()
   {
      var clock = new DeterministicTimeProvider();
      var firstHealthy = new InMemoryAuditSink();
      var secondFailing = new ScriptedAuditSink { AlwaysFail = true };
      var thirdHealthy = new InMemoryAuditSink();
      IAuditSink? capturedSink = null;

      var composite = new CompositeAuditSink(
         [firstHealthy, secondFailing, thirdHealthy],
         AuditFailurePolicy.Ignore,
         onError: (_, sink) => capturedSink = sink);

      await composite.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow()));

      await Assert.That(ReferenceEquals(capturedSink, secondFailing)).IsTrue();
      await Assert.That(firstHealthy.Count).IsEqualTo(1);
      await Assert.That(thirdHealthy.Count).IsEqualTo(1);
   }

   [Test]
   public async Task CompositeAuditSinkThrowPolicyShortCircuitsRemainingSinks()
   {
      var clock = new DeterministicTimeProvider();
      var failingFirst = new ScriptedAuditSink { AlwaysFail = true };
      var second = new InMemoryAuditSink();
      var composite = new CompositeAuditSink(failingFirst, second);
      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await Assert.That(async () => await composite.WriteAsync(record)).Throws<IOException>();
      await Assert.That(async () => await composite.WriteBatchAsync([record])).Throws<IOException>();
      await Assert.That(second.Count).IsEqualTo(0);
   }

   [Test]
   public async Task CompositeAuditSinkHandlesEmptyListNonFlushableSinksAndNullGuards()
   {
      var clock = new DeterministicTimeProvider();

      await Assert.That(() => new CompositeAuditSink((IEnumerable<IAuditSink>)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new CompositeAuditSink([new InMemoryAuditSink(), null!])).Throws<ArgumentNullException>();

      var empty = new CompositeAuditSink([]);
      var record = TestRecordFactory.Create(clock.GetUtcNow());

      await empty.WriteAsync(record);
      await empty.WriteBatchAsync([record]);
      await empty.FlushAsync();

      await Assert.That(async () => await empty.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await empty.WriteBatchAsync(null!)).Throws<ArgumentNullException>();

      var nonFlushablePrimary = new NonFlushableAuditSink();
      var nonFlushableFallback = new NonFlushableAuditSink();
      var composite = new CompositeAuditSink(
         [nonFlushablePrimary],
         AuditFailurePolicy.Fallback,
         fallbackSink: nonFlushableFallback);

      await composite.WriteAsync(record);
      await composite.FlushAsync();

      await Assert.That(nonFlushablePrimary.Count).IsEqualTo(1);
   }

   [Test]
   public async Task FilteredAuditSinkHandlesNonFlushableInnerSinkAndNullGuards()
   {
      var inner = new NonFlushableAuditSink();

      await Assert.That(() => new FilteredAuditSink(null!, static _ => true)).Throws<ArgumentNullException>();
      await Assert.That(() => new FilteredAuditSink(inner, null!)).Throws<ArgumentNullException>();

      var filtered = new FilteredAuditSink(inner, static _ => true);

      await Assert.That(async () => await filtered.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await filtered.WriteBatchAsync(null!)).Throws<ArgumentNullException>();

      await filtered.FlushAsync();
      await Assert.That(inner.Count).IsEqualTo(0);
   }

   [Test]
   public async Task FilteredAuditSinkWriteBatchAsyncThrowsArgumentNullExceptionWhenBatchContainsNullElement()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var filtered = new FilteredAuditSink(inner, AuditFilters.MinSeverity(AuditSeverity.Info));
      var validRecord = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "filter.batch.valid", severity: AuditSeverity.Info);

      await Assert.That(async () => await filtered.WriteBatchAsync([validRecord, null!]))
         .Throws<ArgumentNullException>();

      await Assert.That(inner.Count).IsEqualTo(0);
   }

   [Test]
   public async Task AuditFiltersValidateArgumentsHandleEmptyCombinatorsGlobalScopeAndCaseSensitivity()
   {
      await Assert.That(() => AuditFilters.Category(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.Category("   ")).Throws<ArgumentException>();
      await Assert.That(() => AuditFilters.ScopeType(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.ScopeType(" ")).Throws<ArgumentException>();
      await Assert.That(() => AuditFilters.EventCode(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.EventCode("")).Throws<ArgumentException>();
      await Assert.That(() => AuditFilters.EventCodePrefix(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.EventCodePrefix("  ")).Throws<ArgumentException>();
      await Assert.That(() => AuditFilters.Not(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.And(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditFilters.Or(null!)).Throws<ArgumentNullException>();

      var clock = new DeterministicTimeProvider();
      var globalRecord = TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "Auth.Login.Success",
         category: "Security",
         scopeType: null,
         scopeId: null);

      var scopedRecord = TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "auth.login.success",
         category: "security",
         scopeType: "Guild",
         scopeId: "G-1");

      await Assert.That(AuditFilters.And()(globalRecord)).IsTrue();
      await Assert.That(AuditFilters.Or()(globalRecord)).IsFalse();

      await Assert.That(AuditFilters.Scope(AuditScopeKey.Global)(globalRecord)).IsTrue();
      await Assert.That(AuditFilters.Scope(AuditScopeKey.Global)(scopedRecord)).IsFalse();

      await Assert.That(AuditFilters.EventCode("Auth.Login.Success")(globalRecord)).IsTrue();
      await Assert.That(AuditFilters.EventCode("auth.login.success")(globalRecord)).IsFalse();
      await Assert.That(AuditFilters.EventCodePrefix("Auth.")(globalRecord)).IsTrue();
      await Assert.That(AuditFilters.EventCodePrefix("auth.")(globalRecord)).IsFalse();

      await Assert.That(AuditFilters.Category("SECURITY")(scopedRecord)).IsTrue();
      await Assert.That(AuditFilters.ScopeType("guild")(scopedRecord)).IsTrue();
      await Assert.That(AuditFilters.ScopeType("guild")(globalRecord)).IsFalse();
      await Assert.That(AuditFilters.Not(AuditFilters.EventCode("Auth.Login.Success"))(globalRecord)).IsFalse();
   }
}
