using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Sinks.Tests.DependencyInjection;

public sealed class SinksDependencyInjectionTests
{
   [Test]
   public async Task AuditSinksBuilderExtensionsRegisterAllBuiltInSinksCleanly()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-di-sink-" + Guid.NewGuid().ToString("N"));

      try
      {
         var leaf = new InMemoryAuditSink();
         var services = new ServiceCollection();

         services.AddBeskarAudit()
            .AddNullSink()
            .AddInMemorySink(maxRecords: 100, registerAsReader: true)
            .AddFileSink(tempDir, filePrefix: "di", registerAsReader: false)
            .AddWebhookSink(new Uri("https://example.test/audit"), "secret")
            .AddWebhookSink(o => o.Endpoint = new Uri("https://example.test/audit2"))
            .AddFilteredSink(leaf, AuditFilters.MinSeverity(AuditSeverity.Info))
            .AddBufferedSink(leaf, o => o.MaxBatchSize = 8)
            .AddShardedBufferedSink(leaf, o => o.ShardCount = 2)
            .AddSamplingSink(leaf, o => o.DefaultSampleRate = 1.0)
            .AddBurstDeduplicatingSink(leaf, o => o.Window = TimeSpan.FromSeconds(2))
            .AddResilientSink(leaf, o => o.MaxRetries = 1);

         await using var provider = services.BuildServiceProvider();

         var sinks = provider.GetServices<IAuditSink>().ToList();
         var reader = provider.GetRequiredService<IAuditReader>();
         var purgeable = provider.GetRequiredService<IAuditPurgeable>();
         var checkpointStore = provider.GetRequiredService<IAuditCheckpointStore>();

         await Assert.That(sinks.Count).IsEqualTo(11);
         await Assert.That(reader).IsTypeOf<InMemoryAuditSink>();
         await Assert.That(purgeable).IsTypeOf<InMemoryAuditSink>();
         await Assert.That(checkpointStore).IsTypeOf<InMemoryAuditSink>();
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }
}
