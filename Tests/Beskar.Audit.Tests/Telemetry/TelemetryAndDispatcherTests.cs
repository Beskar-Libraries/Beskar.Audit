using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Governance;
using Beskar.Audit.Hydration;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Telemetry;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Telemetry;

public sealed class TelemetryAndDispatcherTests
{
   [Test]
   public async Task AuditMetricsRecordsAllInstrumentsProtectsSharedInstanceAndActivitySourceTagsSpans()
   {
      AuditMetrics.Shared.Dispose();

      var observedLongs = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
      var observedDoubles = new ConcurrentDictionary<string, double>(StringComparer.Ordinal);
      var observedInts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);

      using var meterListener = new MeterListener();
      meterListener.InstrumentPublished = (instrument, listener) =>
      {
         if (instrument.Meter.Name == AuditMetrics.MeterName)
         {
            listener.EnableMeasurementEvents(instrument);
         }
      };

      meterListener.SetMeasurementEventCallback<long>((inst, value, _, _) =>
      {
         observedLongs.AddOrUpdate(inst.Name, value, (_, existing) => existing + value);
      });

      meterListener.SetMeasurementEventCallback<double>((inst, value, _, _) =>
      {
         observedDoubles.AddOrUpdate(inst.Name, value, (_, existing) => existing + value);
      });

      meterListener.SetMeasurementEventCallback<int>((inst, value, _, _) =>
      {
         observedInts.AddOrUpdate(inst.Name, value, (_, existing) => existing + value);
      });

      meterListener.Start();

      using var metrics = new AuditMetrics();
      metrics.RecordEvent("guild.kick", AuditSeverity.Warning, 1.5);
      metrics.RecordSinkError("db");
      metrics.RecordDropped(3);
      metrics.RecordRetry("db");
      metrics.RecordAlert("anti-nuke", AuditSeverity.Security);
      metrics.RecordBatchFlushed(16);
      metrics.AdjustBufferDepth(5);
      metrics.AdjustBufferDepth(-2);

      await Assert.That(metrics.TotalRecorded).IsEqualTo(1);
      await Assert.That(metrics.TotalSinkErrors).IsEqualTo(1);
      await Assert.That(metrics.TotalDropped).IsEqualTo(3);
      await Assert.That(metrics.TotalRetried).IsEqualTo(1);
      await Assert.That(metrics.TotalAlerts).IsEqualTo(1);
      await Assert.That(observedLongs["beskar.audit.recorded"]).IsGreaterThanOrEqualTo(1);
      await Assert.That(observedLongs["beskar.audit.sink.errors"]).IsGreaterThanOrEqualTo(1);
      await Assert.That(observedLongs["beskar.audit.sink.dropped"]).IsGreaterThanOrEqualTo(3);
      await Assert.That(observedLongs["beskar.audit.sink.retries"]).IsGreaterThanOrEqualTo(1);
      await Assert.That(observedLongs["beskar.audit.alerts"]).IsGreaterThanOrEqualTo(1);
      await Assert.That(observedDoubles["beskar.audit.write.duration_ms"]).IsGreaterThanOrEqualTo(1.5);
      await Assert.That(observedInts["beskar.audit.batch.size"]).IsGreaterThanOrEqualTo(16);

      metrics.Dispose();
      metrics.Dispose();

      var startedActivities = new ConcurrentQueue<string>();
      using var activityListener = new ActivityListener
      {
         ShouldListenTo = static source => source.Name == AuditActivitySource.Name,
         Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
         ActivityStarted = a => startedActivities.Enqueue(a.DisplayName)
      };

      ActivitySource.AddActivityListener(activityListener);

      using (var recAct = AuditActivitySource.StartRecordActivity("guild.ban", AuditSeverity.Security, "guild", "g-1"))
      using (var opAct = AuditActivitySource.StartOperationActivity("guild.purge", "guild", "g-1"))
      {
         await Assert.That(recAct).IsNotNull();
         await Assert.That(opAct).IsNotNull();
      }

      await Assert.That(startedActivities.Count).IsGreaterThanOrEqualTo(2);
   }

   [Test]
   public async Task AsyncRecorderPathsDispatcherPagingAndDelegateHelpersWorkEndToEnd()
   {
      var clock = new DeterministicTimeProvider();
      var asyncSink = new AsyncDelayAuditSink();
      using var metrics = new AuditMetrics();

      var recorder = new AuditRecorder(
         asyncSink,
         new AuditRecorderOptions { TimeProvider = clock, EnableTracing = true },
         metrics: metrics);

      await using (var op = recorder.BeginOperation("async.op", "guild", "g-1"))
      {
         var huge = new string('x', 70_000);
         await recorder.RecordRawAsync("guild.huge", "guild", "g-1", fields: (ref AuditExtraFieldsWriter w) => w.Add("blob", huge));

         var b = new SampleCoreDiff("A", 1, "a@b.com");
         var a = new SampleCoreDiff("B", 2, "a@b.com");
         var diffRec = await recorder.RecordDiffAsync("guild", "g-1", "u-1", "t-1", in b, in a);
         await Assert.That(diffRec).IsNotNull();
      }

      await Assert.That(asyncSink.Records.Count).IsEqualTo(3);

      asyncSink.ThrowSync = true;
      await Assert.That(async () => await recorder.RecordRawAsync("fail.sync")).Throws<IOException>();
      asyncSink.ThrowSync = false;

      asyncSink.ThrowAsync = true;
      await Assert.That(async () => await recorder.RecordRawAsync("fail.async")).Throws<IOException>();
      asyncSink.ThrowAsync = false;

      await Assert.That(metrics.TotalSinkErrors).IsEqualTo(2);

      var secondSink = new InMemoryAuditSink();
      var dispatcher = new AuditSinkDispatcher([asyncSink, secondSink]);
      var sample = asyncSink.Records[0];

      await dispatcher.WriteAsync(sample);
      await dispatcher.WriteBatchAsync([]);
      await dispatcher.WriteBatchAsync([sample, asyncSink.Records[1]]);
      await dispatcher.FlushAsync();

      await Assert.That(secondSink.Count).IsEqualTo(3);
      await Assert.That(asyncSink.FlushCount).IsEqualTo(1);

      var scopedByKey = secondSink.ForScope(new AuditScopeKey("guild", "g-1"));
      var page1 = await AuditReaderPaging.QueryPageCoreAsync(scopedByKey, new AuditQuery { Limit = 1, SortDirection = AuditSortDirection.Ascending });
      var pageDefault = await AuditReaderPaging.QueryPageCoreAsync(scopedByKey, new AuditQuery { Limit = 0 });

      await Assert.That(page1.Items.Count).IsEqualTo(1);
      await Assert.That(page1.HasMore).IsTrue();
      await Assert.That(page1.NextCursor).IsNotNull();
      await Assert.That(pageDefault.HasMore).IsFalse();

      var delegateResolver = new DelegateAuditBatchEntityResolver(
         "custom",
         static (ids, _) => ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(
            ids.ToDictionary(id => id, id => new AuditResolvedEntity { EntityType = "custom", Id = id, DisplayName = id }, StringComparer.Ordinal)));

      var resolved = await delegateResolver.ResolveBatchAsync(["c-1"]);
      await Assert.That(delegateResolver.EntityType).IsEqualTo("custom");
      await Assert.That(resolved.ContainsKey("c-1")).IsTrue();

      var handled = 0;
      var delegateHandler = new DelegateAuditAlertHandler((_, _) =>
      {
         handled++;
         return ValueTask.CompletedTask;
      });

      var alert = new AuditAlert(
         AuditAlertId.NewId(clock.GetUtcNow()),
         "r-1",
         "Rule",
         AuditSeverity.Security,
         clock.GetUtcNow(),
         new AuditScopeKey("guild", "g-1"),
         "u-1",
         "k",
         1,
         TimeSpan.FromSeconds(10),
         sample,
         "alert");

      await delegateHandler.HandleAsync(alert);
      await Assert.That(handled).IsEqualTo(1);
   }
}
