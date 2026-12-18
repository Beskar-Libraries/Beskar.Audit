using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Tests.Helpers;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Tests.DependencyInjection;

public sealed class CoreDependencyInjectionTests
{
   [Test]
   public async Task AddBeskarAuditThrowsWhenNoSinkIsRegistered()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit();

      await using var provider = services.BuildServiceProvider();

      await Assert.That(() => provider.GetRequiredService<IAuditRecorder>())
         .Throws<InvalidOperationException>();
   }

   [Test]
   public async Task AddBeskarAuditComposesAllCoreFeaturesAndDispatchesToMultipleSinks()
   {
      var primarySink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var secondarySink = new InMemoryAuditSink();
      var alertHandler = new RecordingAlertHandler();
      var userResolver = new DelegateEntityResolver("user", ids =>
         ids.ToDictionary(
            id => id,
            id => new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "User:" + id },
            StringComparer.Ordinal));

      var services = new ServiceCollection();
      services.AddSingleton<IAuditReader>(primarySink);

      services.AddBeskarAudit(options =>
         {
            options.HashChainMode = AuditHashChainMode.InRecorder;
         })
         .AddSink(primarySink)
         .AddSink(secondarySink)
         .UseKeyedRedactor("super-secret-key")
         .UseHasher(Sha256AuditHasher.Instance)
         .UseHashStateStore<InMemoryAuditHashStateStore>()
         .UseCryptoShredding()
         .AddContextEnricher(new StaticContextEnricher("corr-di", "Agent/DI"))
         .AddUpcaster("legacy.ev", 1, 2, static _ => """{"migrated":"yes"}"""u8.ToArray())
         .AddLiveStream()
         .AddAnomalyRule(AuditThresholdRule.AntiNuke("r1", "AntiNuke", ["danger.op"], threshold: 1))
         .AddAlertHandler(alertHandler)
         .UseAnomalyDetection()
         .AddCachingEntityResolver(userResolver, ttl: TimeSpan.FromMinutes(1), extractors: AuditEntityIdExtractors.Actor("user"));

      await using var provider = services.BuildServiceProvider();

      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var upcaster = provider.GetRequiredService<IAuditUpcasterPipeline>();
      var liveStream = provider.GetRequiredService<IAuditLiveStream>();
      var hydratedReader = provider.GetRequiredService<IAuditHydratedReader>();
      var protector = provider.GetRequiredService<IAuditPersonalDataProtector>();
      var redactor = provider.GetRequiredService<IAuditRedactor>();

      await Assert.That(liveStream).IsNotNull();
      await Assert.That(protector).IsNotNull();
      var keyedHash = redactor.Redact("secret", AuditRedactionMode.Hash, "[REDACTED]");
      await Assert.That(keyedHash).StartsWith("sha256:");
      await Assert.That(keyedHash).IsNotEqualTo(DefaultAuditRedactor.Instance.Hash("secret"));

      var rec = await recorder.RecordRawAsync("danger.op", "guild", "g-1", actorId: "u-1", message: "boom");

      await Assert.That(rec.CorrelationId).IsEqualTo("corr-di");
      await Assert.That(rec.UserAgent).IsEqualTo("Agent/DI");
      await Assert.That(primarySink.Count).IsEqualTo(1);
      await Assert.That(secondarySink.Count).IsEqualTo(1);
      await Assert.That(alertHandler.Alerts.Count).IsEqualTo(1);

      var hydrated = await hydratedReader.QueryHydratedPageAsync(new AuditQuery());
      await Assert.That(hydrated.TryGetActor(hydrated.Items[0], out var actor)).IsTrue();
      await Assert.That(actor!.DisplayName).IsEqualTo("User:u-1");

      var upcasted = upcaster.Upcast("legacy.ev", 1, 2, "{}"u8.ToArray());
      await Assert.That(Encoding.UTF8.GetString(upcasted.Span)).IsEqualTo("""{"migrated":"yes"}""");
   }
}
