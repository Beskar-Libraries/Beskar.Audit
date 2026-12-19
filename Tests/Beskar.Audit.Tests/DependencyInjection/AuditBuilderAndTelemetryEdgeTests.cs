using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Hydration;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Telemetry;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.Upcasting;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Tests.DependencyInjection;

public sealed class AuditBuilderAndTelemetryEdgeTests
{
   [Test]
   public async Task BuilderRegistersGenericSinkSingleSinkWithoutDispatcherAndGenericEnricher()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddSink<SimpleTestSink>()
         .AddContextEnricher<SimpleTestEnricher>();

      await using var provider = services.BuildServiceProvider();

      var sinks = provider.GetServices<IAuditSink>().ToList();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var record = await recorder.RecordRawAsync("di.single", "tenant", "t-1");

      await Assert.That(sinks.Count).IsEqualTo(1);
      await Assert.That(sinks[0]).IsTypeOf<SimpleTestSink>();
      await Assert.That(((SimpleTestSink)sinks[0]).Received.Count).IsEqualTo(1);
      await Assert.That(record.CorrelationId).IsEqualTo("corr-from-generic-enricher");
      await Assert.That(record.ClientIp).IsEqualTo("203.0.113.5");
   }

   [Test]
   public async Task BuilderUseRedactorUseCryptoShreddingAddUpcasterAndAddEntityResolverWork()
   {
      using var customKeyStore = new InMemoryAuditSubjectKeyStore();
      var customRedactor = new DefaultAuditRedactor("builder-custom-secret");
      var customUpcaster = new DelegateAuditEventUpcaster("ord.ev", 1, 2, static _ => "{\"v\":2}"u8.ToArray());
      var resolver = new DelegateEntityResolver("user", static ids =>
         ids.ToDictionary(id => id, id => new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "R:" + id }, StringComparer.Ordinal));

      var sink = new InMemoryAuditSink();
      var services = new ServiceCollection();
      services.AddSingleton<IAuditReader>(sink);

      services.AddBeskarAudit()
         .AddSink(sink)
         .UseRedactor(customRedactor)
         .UseCryptoShredding(customKeyStore, "[CUSTOM_ERASED]")
         .AddUpcaster(customUpcaster)
         .AddEntityResolver(resolver, AuditEntityIdExtractors.Actor("user"));

      await using var provider = services.BuildServiceProvider();

      var resolvedRedactor = provider.GetRequiredService<IAuditRedactor>();
      var resolvedKeyStore = provider.GetRequiredService<IAuditSubjectKeyStore>();
      var resolvedProtector = (AesGcmAuditPersonalDataProtector)provider.GetRequiredService<IAuditPersonalDataProtector>();
      var resolvedUpcaster = provider.GetRequiredService<IAuditUpcasterPipeline>();
      var hydratedReader = provider.GetRequiredService<IAuditHydratedReader>();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      await Assert.That(ReferenceEquals(resolvedRedactor, customRedactor)).IsTrue();
      await Assert.That(ReferenceEquals(resolvedKeyStore, customKeyStore)).IsTrue();
      await Assert.That(resolvedProtector.ErasedPlaceholder).IsEqualTo("[CUSTOM_ERASED]");

      var upcasted = resolvedUpcaster.Upcast("ord.ev", 1, 2, "{}"u8.ToArray());
      await Assert.That(Encoding.UTF8.GetString(upcasted.Span)).IsEqualTo("{\"v\":2}");

      await recorder.RecordRawAsync("ord.ev", "tenant", "t-1", actorId: "u-9");
      var page = await hydratedReader.QueryHydratedPageAsync(new AuditQuery());

      await Assert.That(page.TryResolve("user", "u-9", out var entity)).IsTrue();
      await Assert.That(entity!.DisplayName).IsEqualTo("R:u-9");
   }

   [Test]
   public async Task BuilderAddLiveStreamCalledTwiceRegistersSingleLiveStreamSink()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit()
         .AddLiveStream(defaultSubscriberCapacity: 16)
         .AddLiveStream(defaultSubscriberCapacity: 32);

      await using var provider = services.BuildServiceProvider();

      var liveStream = provider.GetRequiredService<IAuditLiveStream>();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var sinks = provider.GetServices<IAuditSink>().ToList();

      await Assert.That(sinks.Count).IsEqualTo(1);

      var sub = liveStream.SubscribeAsync();
      await recorder.RecordRawAsync("live.once", "tenant", "t-1");
      ((AuditLiveStream)liveStream).Dispose();

      var received = new List<AuditRecord>();

      await foreach (var item in sub)
      {
         received.Add(item);
      }

      await Assert.That(received.Count).IsEqualTo(1);
   }

   [Test]
   public async Task BuilderExtensionsValidateNullArguments()
   {
      var services = new ServiceCollection();
      var builder = services.AddBeskarAudit();

      await Assert.That(() => new AuditBuilder(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => ((IServiceCollection)null!).AddBeskarAudit()).Throws<ArgumentNullException>();
      await Assert.That(() => ((IAuditBuilder)null!).AddSink<SimpleTestSink>()).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.UseRedactor(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.UseKeyedRedactor("   ")).Throws<ArgumentException>();
      await Assert.That(() => builder.UseHasher(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddContextEnricher(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddUpcaster(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddAnomalyRule(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddAlertHandler(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddEntityResolver(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddCachingEntityResolver(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditActivitySourceEmitsExactTagsAndOmitsEmptyScopeTags()
   {
      using var listener = new ActivityListener
      {
         ShouldListenTo = static source => source.Name == AuditActivitySource.Name,
         Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded
      };

      ActivitySource.AddActivityListener(listener);

      using var scopedRecord = AuditActivitySource.StartRecordActivity("pay.charged", AuditSeverity.Critical, "tenant", "t-7");
      await Assert.That(scopedRecord).IsNotNull();
      await Assert.That(scopedRecord!.GetTagItem("audit.event.code")).IsEqualTo("pay.charged");
      await Assert.That(scopedRecord.GetTagItem("audit.severity")).IsEqualTo("Critical");
      await Assert.That(scopedRecord.GetTagItem("audit.scope.type")).IsEqualTo("tenant");
      await Assert.That(scopedRecord.GetTagItem("audit.scope.id")).IsEqualTo("t-7");

      using var unscopedRecord = AuditActivitySource.StartRecordActivity("sys.ping", AuditSeverity.Trace, null, "");
      await Assert.That(unscopedRecord).IsNotNull();
      await Assert.That(unscopedRecord!.GetTagItem("audit.scope.type")).IsNull();
      await Assert.That(unscopedRecord.GetTagItem("audit.scope.id")).IsNull();

      using var opActivity = AuditActivitySource.StartOperationActivity("bulk.sync", "org", "o-1");
      await Assert.That(opActivity).IsNotNull();
      await Assert.That(opActivity!.GetTagItem("audit.operation.name")).IsEqualTo("bulk.sync");
      await Assert.That(opActivity.GetTagItem("audit.scope.type")).IsEqualTo("org");
      await Assert.That(opActivity.GetTagItem("audit.scope.id")).IsEqualTo("o-1");
   }

   [Test]
   public async Task AuditRecorderWithTracingDisabledDoesNotEmitBeskarAuditActivities()
   {
      var captured = new ConcurrentBag<string>();

      using var listener = new ActivityListener
      {
         ShouldListenTo = static source => source.Name == AuditActivitySource.Name,
         Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
         ActivityStarted = activity =>
         {
            var code = activity.GetTagItem("audit.event.code") as string
               ?? activity.GetTagItem("audit.operation.name") as string;

            if (code is "tracing.disabled.rec" or "tracing.disabled.op" or "tracing.disabled.op.completed")
            {
               captured.Add(code);
            }
         }
      };

      ActivitySource.AddActivityListener(listener);

      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new DeterministicTimeProvider(),
            EnableTracing = false
         });

      await using (var op = recorder.BeginOperation("tracing.disabled.op", "tenant", "t-1"))
      {
         await recorder.RecordRawAsync("tracing.disabled.rec", "tenant", "t-1");
      }

      await Assert.That(captured.IsEmpty).IsTrue();
      await Assert.That(sink.Count).IsEqualTo(2);
   }

   [Test]
   public async Task AuditMetricsRecordsExactBufferDepthAndInstrumentTags()
   {
      var ownerThreadId = Environment.CurrentManagedThreadId;
      var capturing = false;
      var ownedInstruments = new ConcurrentDictionary<Instrument, byte>();
      var recordedTags = new ConcurrentBag<(string Name, long Value, Dictionary<string, object?> Tags)>();
      var bufferDepthTotal = 0L;

      using var listener = new MeterListener();
      listener.InstrumentPublished = (instrument, l) =>
      {
         if (capturing
            && instrument.Meter.Name == AuditMetrics.MeterName
            && Environment.CurrentManagedThreadId == ownerThreadId)
         {
            ownedInstruments[instrument] = 0;
            l.EnableMeasurementEvents(instrument);
         }
      };

      listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
      {
         if (!ownedInstruments.ContainsKey(instrument))
         {
            return;
         }

         if (instrument.Name == "beskar.audit.buffer.depth")
         {
            Interlocked.Add(ref bufferDepthTotal, value);
            return;
         }

         var tagDict = new Dictionary<string, object?>(StringComparer.Ordinal);

         foreach (var tag in tags)
         {
            tagDict[tag.Key] = tag.Value;
         }

         recordedTags.Add((instrument.Name, value, tagDict));
      });

      listener.Start();

      AuditMetrics metrics;
      capturing = true;

      try
      {
         metrics = new AuditMetrics();
      }
      finally
      {
         capturing = false;
      }

      using (metrics)
      {
         metrics.RecordEvent("tag.ev", AuditSeverity.Security, 2.5);
         metrics.RecordSinkError("postgres");
         metrics.RecordRetry("postgres");
         metrics.RecordAlert("rule-99", AuditSeverity.Warning);
         metrics.AdjustBufferDepth(10);
         metrics.AdjustBufferDepth(-4);
      }

      await Assert.That(Interlocked.Read(ref bufferDepthTotal)).IsEqualTo(6L);

      var recordedEntry = recordedTags.First(static x => x.Name == "beskar.audit.recorded");
      await Assert.That(recordedEntry.Tags["event.code"]).IsEqualTo("tag.ev");
      await Assert.That(recordedEntry.Tags["severity"]).IsEqualTo("Security");

      var sinkErrorEntry = recordedTags.First(static x => x.Name == "beskar.audit.sink.errors");
      await Assert.That(sinkErrorEntry.Tags["sink"]).IsEqualTo("postgres");

      var retryEntry = recordedTags.First(static x => x.Name == "beskar.audit.sink.retries");
      await Assert.That(retryEntry.Tags["sink"]).IsEqualTo("postgres");

      var alertEntry = recordedTags.First(static x => x.Name == "beskar.audit.alerts");
      await Assert.That(alertEntry.Tags["rule.id"]).IsEqualTo("rule-99");
      await Assert.That(alertEntry.Tags["severity"]).IsEqualTo("Warning");
   }
}
