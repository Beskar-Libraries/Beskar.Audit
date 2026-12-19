using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Tests.Helpers;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Sinks.Tests.DependencyInjection;

public sealed class AuditSinksBuilderExtensionsTests
{
   [Test]
   public async Task SecondAddInMemorySinkRegistersAdditionalSinkWithoutOverwritingSingletonOrReader()
   {
      var clock = new DeterministicTimeProvider();
      var services = new ServiceCollection();

      services.AddBeskarAudit()
         .AddInMemorySink(maxRecords: 100, registerAsReader: true)
         .AddInMemorySink(maxRecords: 50, registerAsReader: true);

      await using var provider = services.BuildServiceProvider();

      var sinks = provider.GetServices<IAuditSink>().ToArray();
      var primarySingleton = provider.GetRequiredService<InMemoryAuditSink>();
      var reader = provider.GetRequiredService<IAuditReader>();

      await Assert.That(sinks.Length).IsEqualTo(2);
      await Assert.That(ReferenceEquals(sinks[0], primarySingleton)).IsTrue();
      await Assert.That(ReferenceEquals(reader, primarySingleton)).IsTrue();
      await Assert.That(ReferenceEquals(sinks[1], primarySingleton)).IsFalse();

      await sinks[1].WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "second.only"));

      await Assert.That(primarySingleton.Count).IsEqualTo(0);
      await Assert.That(((InMemoryAuditSink)sinks[1]).Count).IsEqualTo(1);
   }

   [Test]
   public async Task AddInMemorySinkWithRegisterAsReaderFalseDoesNotRegisterReaderPurgeableOrCheckpointStore()
   {
      var services = new ServiceCollection();

      services.AddBeskarAudit()
         .AddInMemorySink(maxRecords: 100, registerAsReader: false);

      await using var provider = services.BuildServiceProvider();

      await Assert.That(provider.GetService<InMemoryAuditSink>()).IsNotNull();
      await Assert.That(provider.GetService<IAuditSink>()).IsNotNull();
      await Assert.That(provider.GetService<IAuditReader>()).IsNull();
      await Assert.That(provider.GetService<IAuditPurgeable>()).IsNull();
      await Assert.That(provider.GetService<IAuditCheckpointStore>()).IsNull();
   }

   [Test]
   public async Task SecondAddInMemorySinkWithRegisterAsReaderTrueRegistersReaderInterfacesWhenFirstDidNot()
   {
      var services = new ServiceCollection();

      services.AddBeskarAudit()
         .AddInMemorySink(maxRecords: 100, registerAsReader: false)
         .AddInMemorySink(maxRecords: 50, registerAsReader: true);

      await using var provider = services.BuildServiceProvider();

      await Assert.That(provider.GetServices<IAuditSink>().Count()).IsEqualTo(2);
      await Assert.That(provider.GetService<IAuditReader>()).IsNotNull();
      await Assert.That(provider.GetService<IAuditPurgeable>()).IsNotNull();
      await Assert.That(provider.GetService<IAuditCheckpointStore>()).IsNotNull();
   }

   [Test]
   public async Task AddFileSinkWithConfigureActionAndRegisterAsReaderTrueWiresAllInterfacesAndOptions()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var services = new ServiceCollection();

         services.AddBeskarAudit()
            .AddFileSink(
               options =>
               {
                  options.DirectoryPath = tempDir;
                  options.FilePrefix = "customdi";
                  options.MaxFileSizeBytes = 1024;
                  options.FlushImmediately = true;
               },
               registerAsReader: true);

         await using var provider = services.BuildServiceProvider();

         var fileSink = provider.GetRequiredService<FileAuditSink>();
         var sink = provider.GetRequiredService<IAuditSink>();
         var flushable = provider.GetRequiredService<IAuditFlushableSink>();
         var reader = provider.GetRequiredService<IAuditReader>();
         var purgeable = provider.GetRequiredService<IAuditPurgeable>();

         await Assert.That(ReferenceEquals(sink, fileSink)).IsTrue();
         await Assert.That(ReferenceEquals(flushable, fileSink)).IsTrue();
         await Assert.That(ReferenceEquals(reader, fileSink)).IsTrue();
         await Assert.That(ReferenceEquals(purgeable, fileSink)).IsTrue();

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "di.file.action"));

         var files = fileSink.GetLogFiles();

         await Assert.That(files.Count).IsEqualTo(1);
         await Assert.That(Path.GetFileName(files[0])).StartsWith("customdi-");
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task SecondAddFileSinkRegistersAdditionalFlushableSink()
   {
      var dirA = Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-a-" + Guid.NewGuid().ToString("N"));
      var dirB = Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-b-" + Guid.NewGuid().ToString("N"));

      try
      {
         var services = new ServiceCollection();

         services.AddBeskarAudit()
            .AddFileSink(dirA)
            .AddFileSink(dirB);

         await using var provider = services.BuildServiceProvider();

         await Assert.That(provider.GetServices<IAuditSink>().Count()).IsEqualTo(2);
         await Assert.That(provider.GetServices<IAuditFlushableSink>().Count()).IsEqualTo(2);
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
   [Timeout(10_000)]
   public async Task AddShardedBufferedSinkResolvesCustomAuditHasherFromDiContainer(CancellationToken ct)
   {
      var clock = new DeterministicTimeProvider();
      var spyHasher = new SpyAuditHasher();
      var store = new InMemoryAuditSink(hasher: spyHasher);
      var services = new ServiceCollection();

      services.AddSingleton<IAuditHasher>(spyHasher);
      services.AddBeskarAudit()
         .AddShardedBufferedSink(
            store,
            options =>
            {
               options.ShardCount = 2;
               options.MaxBatchSize = 2;
               options.FlushInterval = TimeSpan.FromMilliseconds(20);
               options.AssignHashChainPerShard = true;
            });

      await using var provider = services.BuildServiceProvider();
      var sharded = (ShardedBufferedAuditSink)provider.GetRequiredService<IAuditSink>();

      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "di-hash", eventCode: "di.hashed"), ct);
      await sharded.CompleteAndFlushAsync(ct);

      var verification = await store.VerifyChainAsync(new AuditScopeKey("guild", "di-hash"), ct);

      await Assert.That(spyHasher.ComputeCount).IsGreaterThanOrEqualTo(1);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task AddInMemorySinkAndAddFileSinkResolveCustomAuditHasherFromDiContainer()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         var spyHasher = new SpyAuditHasher();
         var scope = new AuditScopeKey("guild", "di-reader-hash");
         var services = new ServiceCollection();

         services.AddSingleton<IAuditHasher>(spyHasher);
         services.AddBeskarAudit()
            .AddInMemorySink(registerAsReader: true)
            .AddFileSink(tempDir, filePrefix: "dihash", registerAsReader: false);

         await using var provider = services.BuildServiceProvider();
         var memSink = provider.GetRequiredService<InMemoryAuditSink>();
         var fileSink = provider.GetRequiredService<FileAuditSink>();

         var draft = TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "di-reader-hash", eventCode: "hash.verify");
         var hash = DefaultAuditHasher.Instance.ComputeRecordHash(draft, AuditSequenceNumber.First, AuditHash.Genesis);
         var stamped = draft.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, hash);

         await memSink.WriteAsync(stamped);
         await fileSink.WriteAsync(stamped);

         var memResult = await memSink.VerifyChainAsync(scope);
         var fileResult = await fileSink.VerifyChainAsync(scope);

         await Assert.That(memResult.IsValid).IsTrue();
         await Assert.That(fileResult.IsValid).IsTrue();
         await Assert.That(spyHasher.ComputeCount).IsEqualTo(2);
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task BuilderExtensionsGuardNullBuilderAndNullRequiredArguments()
   {
      IAuditBuilder nullBuilder = null!;
      var leaf = new InMemoryAuditSink();
      var validUri = new Uri("https://example.test/audit");

      await Assert.That(() => nullBuilder.AddNullSink()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddInMemorySink()).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddFileSink(_ => { })).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddFileSink("dir")).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddWebhookSink(_ => { })).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddWebhookSink(validUri)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddFilteredSink(leaf, static _ => true)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddBufferedSink(leaf)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddShardedBufferedSink(leaf)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddSamplingSink(leaf)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddBurstDeduplicatingSink(leaf)).Throws<ArgumentNullException>();
      await Assert.That(() => nullBuilder.AddResilientSink(leaf)).Throws<ArgumentNullException>();

      var services = new ServiceCollection();
      var builder = services.AddBeskarAudit();

      await Assert.That(() => builder.AddFileSink((Action<FileAuditSinkOptions>)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddWebhookSink((Action<WebhookAuditSinkOptions>)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddWebhookSink((Uri)null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddFilteredSink(null!, static _ => true)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddFilteredSink(leaf, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddBufferedSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddShardedBufferedSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddSamplingSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddBurstDeduplicatingSink(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => builder.AddResilientSink(null!)).Throws<ArgumentNullException>();
   }
}
