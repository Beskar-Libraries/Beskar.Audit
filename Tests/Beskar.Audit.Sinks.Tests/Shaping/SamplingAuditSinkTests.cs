using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Shaping;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Shaping;

public sealed class SamplingAuditSinkTests
{
   [Test]
   public async Task DeterministicSamplingMatchesConfiguredRatesWithinTightToleranceAndRepeatsAcrossInstances()
   {
      var clock = new DeterministicTimeProvider();
      double[] targetRates = [0.25, 0.50, 0.75];
      const int sampleSize = 2_000;

      for (var r = 0; r < targetRates.Length; r++)
      {
         var rate = targetRates[r];
         var optionsA = new SamplingAuditSinkOptions
         {
            AlwaysKeepMinSeverity = AuditSeverity.Security,
            DefaultSampleRate = rate,
            DeterministicKeySelector = static rec => rec.TraceId
         };

         var optionsB = new SamplingAuditSinkOptions
         {
            AlwaysKeepMinSeverity = AuditSeverity.Security,
            DefaultSampleRate = rate,
            DeterministicKeySelector = static rec => rec.TraceId
         };

         var innerA = new InMemoryAuditSink();
         var innerB = new InMemoryAuditSink();
         var sinkA = new SamplingAuditSink(innerA, optionsA);
         var sinkB = new SamplingAuditSink(innerB, optionsB);

         for (var i = 0; i < sampleSize; i++)
         {
            var rec = TestRecordFactory.Create(
               clock.GetUtcNow(),
               eventCode: "sample.dist",
               severity: AuditSeverity.Info,
               traceId: string.Create(CultureInfo.InvariantCulture, $"trace-key-{i}"));

            await sinkA.WriteAsync(rec);
            await sinkB.WriteAsync(rec);
         }

         var observedRate = sinkA.TotalKept / (double)sampleSize;
         var keptIdsA = innerA.Snapshot().Select(static x => x.TraceId).ToArray();
         var keptIdsB = innerB.Snapshot().Select(static x => x.TraceId).ToArray();

         await Assert.That(Math.Abs(observedRate - rate)).IsLessThan(0.05);
         await Assert.That(sinkA.TotalKept + sinkA.TotalSampledOut).IsEqualTo(sampleSize);
         await Assert.That(keptIdsA.SequenceEqual(keptIdsB)).IsTrue();
      }
   }

   [Test]
   public async Task ProbabilisticFallbackHandlesNullSelectorNullKeyAndEmptyKey()
   {
      var clock = new DeterministicTimeProvider();
      Func<AuditRecord, string?>?[] selectors =
      [
         null,
         static _ => null,
         static _ => string.Empty
      ];

      for (var s = 0; s < selectors.Length; s++)
      {
         var inner = new InMemoryAuditSink();
         var sink = new SamplingAuditSink(
            inner,
            new SamplingAuditSinkOptions
            {
               AlwaysKeepMinSeverity = AuditSeverity.Security,
               DefaultSampleRate = 0.5,
               DeterministicKeySelector = selectors[s]
            });

         for (var i = 0; i < 400; i++)
         {
            await sink.WriteAsync(TestRecordFactory.Create(
               clock.GetUtcNow(),
               eventCode: "prob.fallback",
               severity: AuditSeverity.Info));
         }

         await Assert.That(sink.TotalKept + sink.TotalSampledOut).IsEqualTo(400);
         await Assert.That(sink.TotalKept).IsGreaterThan(0);
         await Assert.That(sink.TotalSampledOut).IsGreaterThan(0);
         await Assert.That(inner.Count).IsEqualTo((int)sink.TotalKept);
      }
   }

   [Test]
   public async Task ConstructorValidatesDefaultSeverityAndEventCodeSampleRates()
   {
      var inner = new InMemoryAuditSink();
      double[] invalidRates = [-0.01, 1.01, double.NaN, double.PositiveInfinity, double.NegativeInfinity];

      for (var i = 0; i < invalidRates.Length; i++)
      {
         var bad = invalidRates[i];

         await Assert.That(() => new SamplingAuditSink(inner, new SamplingAuditSinkOptions { DefaultSampleRate = bad }))
            .Throws<ArgumentOutOfRangeException>();

         var severityOptions = new SamplingAuditSinkOptions();
         severityOptions.SeveritySampleRates[AuditSeverity.Info] = bad;
         await Assert.That(() => new SamplingAuditSink(inner, severityOptions))
            .Throws<ArgumentOutOfRangeException>();

         var codeOptions = new SamplingAuditSinkOptions();
         codeOptions.EventCodeSampleRates["bad.code"] = bad;
         await Assert.That(() => new SamplingAuditSink(inner, codeOptions))
            .Throws<ArgumentOutOfRangeException>();
      }
   }

   [Test]
   public async Task WriteBatchAsyncTracksTotalKeptAndTotalSampledOutAcrossAllSlicePatterns()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var options = new SamplingAuditSinkOptions
      {
         AlwaysKeepMinSeverity = AuditSeverity.Warning,
         DefaultSampleRate = 0.0
      };

      options.EventCodeSampleRates["keep"] = 1.0;

      var sink = new SamplingAuditSink(inner, options);
      var keep1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "keep", severity: AuditSeverity.Info);
      var keep2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "keep", severity: AuditSeverity.Info);
      var drop1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "drop", severity: AuditSeverity.Info);
      var drop2 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "drop", severity: AuditSeverity.Info);

      await sink.WriteBatchAsync([keep1, keep2]);
      await Assert.That(sink.TotalKept).IsEqualTo(2);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(0);

      await sink.WriteBatchAsync([drop1, drop2]);
      await Assert.That(sink.TotalKept).IsEqualTo(2);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(2);

      await sink.WriteBatchAsync([keep1, drop1, keep2]);
      await Assert.That(sink.TotalKept).IsEqualTo(4);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(3);

      await sink.WriteBatchAsync([drop1, keep1, drop2, keep2]);
      await Assert.That(sink.TotalKept).IsEqualTo(6);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(5);
      await Assert.That(inner.Count).IsEqualTo(6);
   }

   [Test]
   public async Task PrecedencePrefersAlwaysKeepMinSeverityThenEventCodeThenSeverityThenDefault()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var options = new SamplingAuditSinkOptions
      {
         AlwaysKeepMinSeverity = AuditSeverity.Warning,
         DefaultSampleRate = 0.0
      };

      options.SeveritySampleRates[AuditSeverity.Info] = 1.0;
      options.EventCodeSampleRates["code.zero"] = 0.0;
      options.EventCodeSampleRates["code.one"] = 1.0;

      var sink = new SamplingAuditSink(inner, options);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "code.zero", severity: AuditSeverity.Warning));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "code.zero", severity: AuditSeverity.Info));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "code.one", severity: AuditSeverity.Trace));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "other", severity: AuditSeverity.Info));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "other", severity: AuditSeverity.Trace));

      await Assert.That(sink.TotalKept).IsEqualTo(3);
      await Assert.That(sink.TotalSampledOut).IsEqualTo(2);
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentWritesAccountForEveryRecordThreadSafely(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();
      var sink = new SamplingAuditSink(
         inner,
         new SamplingAuditSinkOptions
         {
            AlwaysKeepMinSeverity = AuditSeverity.Security,
            DefaultSampleRate = 0.5,
            DeterministicKeySelector = static r => r.TraceId
         });

      const int workers = 8;
      const int perWorker = 100;
      using var barrier = new CountdownEvent(workers);
      var tasks = new Task[workers];

      for (var w = 0; w < workers; w++)
      {
         var workerId = w;
         tasks[w] = Task.Run(
            async () =>
            {
               barrier.Signal();
               barrier.Wait(ct);

               for (var i = 0; i < perWorker; i++)
               {
                  var rec = TestRecordFactory.Create(
                     clock.GetUtcNow(),
                     eventCode: "conc.sample",
                     severity: AuditSeverity.Info,
                     traceId: string.Create(CultureInfo.InvariantCulture, $"t-{workerId}-{i}"));

                  await sink.WriteAsync(rec, ct).ConfigureAwait(false);
               }
            },
            ct);
      }

      await Task.WhenAll(tasks);

      await Assert.That(sink.TotalKept + sink.TotalSampledOut).IsEqualTo(workers * perWorker);
      await Assert.That(inner.Count).IsEqualTo((int)sink.TotalKept);
   }

   [Test]
   public async Task FlushAsyncHandlesNonFlushableInnerSinkAndGuardsRejectNullArguments()
   {
      await Assert.That(() => new SamplingAuditSink(null!)).Throws<ArgumentNullException>();

      var inner = new NonFlushableAuditSink();
      var sink = new SamplingAuditSink(inner);

      await Assert.That(async () => await sink.WriteAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync([null!])).Throws<ArgumentNullException>();

      await sink.FlushAsync();
      await Assert.That(inner.Count).IsEqualTo(0);
   }
}
