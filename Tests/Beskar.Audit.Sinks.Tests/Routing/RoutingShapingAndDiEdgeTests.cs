using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Sinks.Shaping;
using Beskar.Audit.Sinks.Tests.Helpers;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Sinks.Tests.Routing;

public sealed class RoutingShapingAndDiEdgeTests
{
   [Test]
   public async Task CompositeAuditSinkRoutesInternalTimeoutToFallbackUnderFallbackPolicy()
   {
      var clock = new DeterministicTimeProvider();
      var fallback = new InMemoryAuditSink();
      var composite = new CompositeAuditSink(
         [new TimeoutThrowingAuditSink()],
         failurePolicy: AuditFailurePolicy.Fallback,
         fallbackSink: fallback);

      await composite.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "http.timeout"));

      await Assert.That(fallback.Count).IsEqualTo(1);
   }

   [Test]
   public async Task SamplingAuditSinkRejectsNaNSampleRate()
   {
      var inner = new InMemoryAuditSink();

      await Assert.That(() => new SamplingAuditSink(
         inner,
         new SamplingAuditSinkOptions
         {
            DefaultSampleRate = double.NaN
         })).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task BurstDeduplicatingAuditSinkProducesValidJsonEvenWhenExtraJsonIsMalformed()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new InMemoryAuditSink();

      await using var sink = new BurstDeduplicatingAuditSink(
         inner,
         new BurstDeduplicatingAuditSinkOptions
         {
            Window = TimeSpan.FromSeconds(30),
            TimeProvider = clock
         });

      var r1 = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "burst.bad", extraJson: "not-valid-json");
      var r2 = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "burst.bad", extraJson: "not-valid-json");

      await sink.WriteAsync(r1);
      await sink.WriteAsync(r2);
      await sink.FlushAsync();

      var records = inner.Snapshot();
      var summary = records[^1];

      using var doc = JsonDocument.Parse(summary.ExtraJson!);

      await Assert.That(doc.RootElement.ValueKind).IsEqualTo(JsonValueKind.Object);
   }

   [Test]
   public async Task MultipleAddFileSinkRegistrationsWriteToEachDirectoryOnce()
   {
      var dirA = Path.Combine(Path.GetTempPath(), "beskar-audit-di-a-" + Guid.NewGuid().ToString("N"));
      var dirB = Path.Combine(Path.GetTempPath(), "beskar-audit-di-b-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var services = new ServiceCollection();

         services.AddBeskarAudit()
            .AddFileSink(dirA)
            .AddFileSink(dirB);

         await using (var provider = services.BuildServiceProvider())
         {
            var sinks = provider.GetServices<IAuditSink>().ToArray();
            var record = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "di.dual.file");

            for (var i = 0; i < sinks.Length; i++)
            {
               await sinks[i].WriteAsync(record);
            }
         }

         await using var readerA = new FileAuditSink(dirA);
         await using var readerB = new FileAuditSink(dirB);

         await Assert.That(await readerA.CountAsync(new AuditQuery())).IsEqualTo(1);
         await Assert.That(await readerB.CountAsync(new AuditQuery())).IsEqualTo(1);
      }
      finally
      {
         if (Directory.Exists(dirA))
         {
            Directory.Delete(dirA, recursive: true);
         }

         if (Directory.Exists(dirB))
         {
            Directory.Delete(dirB, recursive: true);
         }
      }
   }

   [Test]
   public async Task AuditSinkPagingHandlesIntMaxValueLimitWithoutOverflow()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "page.1"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "page.2"));

      var page = await sink.QueryPageAsync(new AuditQuery { Limit = int.MaxValue });

      await Assert.That(page.Items.Count).IsEqualTo(2);
      await Assert.That(page.HasMore).IsFalse();
   }
}
