using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Sinks.Shaping;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Shaping;

public sealed class ShapingSinksTests
{
   [Test]
   public async Task SamplingAuditSinkAppliesSeverityPrecedenceOverridesAndDeterministicTraceSampling()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();
      var options = new SamplingAuditSinkOptions
      {
         AlwaysKeepMinSeverity = AuditSeverity.Notice,
         DefaultSampleRate = 0.0,
         DeterministicKeySelector = static r => r.TraceId
      };

      options.SeveritySampleRates[AuditSeverity.Info] = 0.5;
      options.EventCodeSampleRates["always.keep"] = 1.0;
      options.EventCodeSampleRates["always.drop"] = 0.0;

      var sink = new SamplingAuditSink(inner, options);

      var notice = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "always.drop", severity: AuditSeverity.Notice);
      var keptCode = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "always.keep", severity: AuditSeverity.Trace);
      var droppedCode = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "always.drop", severity: AuditSeverity.Info);
      var droppedDefault = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "trace.noise", severity: AuditSeverity.Trace);

      await sink.WriteAsync(notice);
      await sink.WriteAsync(keptCode);
      await sink.WriteAsync(droppedCode);
      await sink.WriteAsync(droppedDefault);

      await Assert.That(sink.TotalKept).IsEqualTo(2);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(2);

      await sink.WriteBatchAsync([]);
      await sink.WriteBatchAsync([droppedCode, droppedDefault]);
      await sink.WriteBatchAsync([notice, keptCode]);
      await sink.WriteBatchAsync([notice, droppedCode, keptCode]);
      await sink.WriteBatchAsync([droppedCode, notice, droppedDefault, keptCode]);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(8);

      var consistentInner = new ScriptedAuditSink();
      var consistentSink = new SamplingAuditSink(consistentInner, options);
      var traceProbe = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "info.step", severity: AuditSeverity.Info, traceId: "trace-stable-42");

      for (var i = 0; i < 10; i++)
      {
         await consistentSink.WriteAsync(traceProbe);
      }

      var keptCount = consistentInner.Snapshot().Count;
      await Assert.That(keptCount == 0 || keptCount == 10).IsTrue();

      await sink.FlushAsync();
      await Assert.That(inner.FlushCount).IsEqualTo(1);
   }

   [Test]
   public async Task BurstDeduplicatingAuditSinkCoalescesWithinWindowEmitsSummariesAndBypassesHighSeverity()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new ScriptedAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(5),
            BypassMinSeverity = AuditSeverity.Warning,
            MaxTrackedKeys = 2,
            TimeProvider = clock
         });

      var noisy = TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "cache.miss",
         severity: AuditSeverity.Info,
         message: "Cache miss",
         extraJson: """{"region":"eu"}""");

      await sink.WriteAsync(noisy);
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(noisy);
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(noisy);

      await Assert.That(inner.Snapshot().Count).IsEqualTo(1);
      await Assert.That(sink.TotalCoalesced).IsEqualTo(2);

      var warning = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "sec.warn", severity: AuditSeverity.Warning);
      await sink.WriteAsync(warning);
      await sink.WriteAsync(warning);
      await Assert.That(inner.Snapshot().Count).IsEqualTo(3);

      var prematureFlush = await sink.FlushSummariesAsync(flushAll: false);
      await Assert.That(prematureFlush).IsEqualTo(0);

      clock.Advance(TimeSpan.FromSeconds(5));
      await sink.WriteAsync(noisy);

      var recordsAfterRollover = inner.Snapshot();
      await Assert.That(recordsAfterRollover.Count).IsEqualTo(5);

      var summary = recordsAfterRollover[3];
      await Assert.That(summary.Message!).Contains("repeated 2 more time(s)");
      await Assert.That(summary.ExtraJson!).Contains("\"coalescedCount\":2");
      await Assert.That(summary.ExtraJson!).Contains("\"originalExtra\":{\"region\":\"eu\"}");

      await sink.WriteAsync(noisy);
      clock.Advance(TimeSpan.FromSeconds(6));

      var key2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.k2", severity: AuditSeverity.Info);
      var key3 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "ev.k3", severity: AuditSeverity.Info);
      await sink.WriteAsync(key2);
      await sink.WriteAsync(key2);
      await sink.WriteAsync(key3);

      var expiredFlushed = await sink.FlushSummariesAsync(flushAll: true);
      await Assert.That(expiredFlushed).IsEqualTo(1);

      await sink.FlushAsync();
      await Assert.That(inner.FlushCount).IsEqualTo(1);
   }
}
