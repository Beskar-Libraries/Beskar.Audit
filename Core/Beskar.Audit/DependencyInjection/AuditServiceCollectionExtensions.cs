using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Telemetry;
using Beskar.Audit.Upcasting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Audit.DependencyInjection;

/// <summary>
/// Dependency-injection registration entry points for Beskar.Audit.
/// </summary>
public static class AuditServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers core Beskar.Audit services and returns an <see cref="IAuditBuilder"/> for composing sinks, adapters, and features.
      /// </summary>
      public IAuditBuilder AddBeskarAudit(Action<AuditRecorderOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(services);

         var options = new AuditRecorderOptions();
         configure?.Invoke(options);

         services.TryAddSingleton(options);
         services.TryAddSingleton<IAuditRedactor>(DefaultAuditRedactor.Instance);
         services.TryAddSingleton<IAuditHasher>(Sha256AuditHasher.Instance);
         services.TryAddSingleton<IAuditHashStateStore, InMemoryAuditHashStateStore>();
         services.TryAddSingleton(AuditMetrics.Shared);

         services.TryAddEnumerable(ServiceDescriptor.Singleton<IAuditContextEnricher>(AuditAmbientContextEnricher.Instance));

         services.TryAddSingleton<IAuditUpcasterPipeline>(static provider =>
         {
            var pipeline = new AuditUpcasterPipeline();

            foreach (var upcaster in provider.GetServices<IAuditEventUpcaster>())
            {
               pipeline.Register(upcaster);
            }

            return pipeline;
         });

         services.TryAddSingleton<IAuditRecorder>(static provider =>
         {
            var sinks = MaterializeSinks(provider.GetServices<IAuditSink>());

            if (sinks.Length == 0)
            {
               throw new InvalidOperationException(
                  "No IAuditSink is registered. Register at least one sink via IAuditBuilder before resolving IAuditRecorder.");
            }

            var rootSink = sinks.Length == 1 ? sinks[0] : new AuditSinkDispatcher(sinks);

            return new AuditRecorder(
               sink: rootSink,
               options: provider.GetRequiredService<AuditRecorderOptions>(),
               redactor: provider.GetRequiredService<IAuditRedactor>(),
               enrichers: provider.GetServices<IAuditContextEnricher>(),
               hasher: provider.GetRequiredService<IAuditHasher>(),
               hashStateStore: provider.GetRequiredService<IAuditHashStateStore>(),
               personalDataProtector: provider.GetService<IAuditPersonalDataProtector>(),
               metrics: provider.GetRequiredService<AuditMetrics>());
         });

         services.TryAddSingleton(static provider => new AuditBatchHydrator(
            provider.GetServices<IAuditBatchEntityResolver>(),
            provider.GetServices<IAuditEntityIdExtractor>()));

         services.TryAddSingleton<IAuditHydratedReader>(static provider => new AuditHydratedReader(
            provider.GetRequiredService<IAuditReader>(),
            provider.GetRequiredService<AuditBatchHydrator>()));

         return new AuditBuilder(services);
      }
   }

   private static IAuditSink[] MaterializeSinks(IEnumerable<IAuditSink> sinks)
   {
      var list = sinks.ToList();
      return list.Count == 0 ? [] : [.. list];
   }
}
