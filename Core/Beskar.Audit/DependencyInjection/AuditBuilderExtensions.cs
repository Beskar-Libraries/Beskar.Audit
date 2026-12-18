using System.Diagnostics.CodeAnalysis;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Hydration;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Streaming;
using Beskar.Audit.Telemetry;
using Beskar.Audit.Upcasting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Audit.DependencyInjection;

/// <summary>
/// Fluent <see cref="IAuditBuilder"/> extension members for configuring Beskar.Audit core capabilities.
/// </summary>
public static class AuditBuilderExtensions
{
   extension(IAuditBuilder builder)
   {
      /// <summary>Registers a sink implementation type as an <see cref="IAuditSink"/>.</summary>
      public IAuditBuilder AddSink<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TSink>()
         where TSink : class, IAuditSink
      {
         ArgumentNullException.ThrowIfNull(builder);

         builder.Services.AddSingleton<IAuditSink, TSink>();
         return builder;
      }

      /// <summary>Registers a pre-constructed <see cref="IAuditSink"/> instance.</summary>
      public IAuditBuilder AddSink(IAuditSink sink)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(sink);

         builder.Services.AddSingleton(sink);
         return builder;
      }

      /// <summary>Replaces the default <see cref="IAuditRedactor"/> with <paramref name="redactor"/>.</summary>
      public IAuditBuilder UseRedactor(IAuditRedactor redactor)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(redactor);

         builder.Services.Replace(ServiceDescriptor.Singleton(redactor));
         return builder;
      }

      /// <summary>Configures a keyed HMAC-SHA256 <see cref="DefaultAuditRedactor"/> derived from <paramref name="hashSecret"/>.</summary>
      public IAuditBuilder UseKeyedRedactor(string hashSecret)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentException.ThrowIfNullOrWhiteSpace(hashSecret);

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditRedactor>(_ => new DefaultAuditRedactor(hashSecret)));
         return builder;
      }

      /// <summary>Replaces the default <see cref="IAuditHasher"/> with <paramref name="hasher"/>.</summary>
      public IAuditBuilder UseHasher(IAuditHasher hasher)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(hasher);

         builder.Services.Replace(ServiceDescriptor.Singleton(hasher));
         return builder;
      }

      /// <summary>Replaces the default <see cref="IAuditHashStateStore"/> with <typeparamref name="TStore"/>.</summary>
      public IAuditBuilder UseHashStateStore<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TStore>()
         where TStore : class, IAuditHashStateStore
      {
         ArgumentNullException.ThrowIfNull(builder);

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditHashStateStore, TStore>());
         return builder;
      }

      /// <summary>Enables AES-256-GCM GDPR crypto-shredding using <paramref name="keyStore"/> (or an in-memory key store by default).</summary>
      public IAuditBuilder UseCryptoShredding(
         IAuditSubjectKeyStore? keyStore = null,
         string erasedPlaceholder = "[ERASED]")
      {
         ArgumentNullException.ThrowIfNull(builder);

         if (keyStore is not null)
         {
            builder.Services.Replace(ServiceDescriptor.Singleton(keyStore));
         }
         else
         {
            builder.Services.TryAddSingleton<IAuditSubjectKeyStore, InMemoryAuditSubjectKeyStore>();
         }

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditPersonalDataProtector>(
            provider => new AesGcmAuditPersonalDataProtector(
               provider.GetRequiredService<IAuditSubjectKeyStore>(),
               erasedPlaceholder)));

         return builder;
      }

      /// <summary>Registers an <see cref="IAuditContextEnricher"/> implementation type.</summary>
      public IAuditBuilder AddContextEnricher<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TEnricher>()
         where TEnricher : class, IAuditContextEnricher
      {
         ArgumentNullException.ThrowIfNull(builder);

         builder.Services.AddSingleton<IAuditContextEnricher, TEnricher>();
         return builder;
      }

      /// <summary>Registers an <see cref="IAuditContextEnricher"/> instance.</summary>
      public IAuditBuilder AddContextEnricher(IAuditContextEnricher enricher)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(enricher);

         builder.Services.AddSingleton(enricher);
         return builder;
      }

      /// <summary>Registers an <see cref="IAuditEventUpcaster"/> step.</summary>
      public IAuditBuilder AddUpcaster(IAuditEventUpcaster upcaster)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(upcaster);

         builder.Services.AddSingleton(upcaster);
         return builder;
      }

      /// <summary>Registers a delegate-based schema upcaster for <paramref name="eventCode"/>.</summary>
      public IAuditBuilder AddUpcaster(
         string eventCode,
         int fromVersion,
         int toVersion,
         AuditUpcasterTransform transform)
         => builder.AddUpcaster(new DelegateAuditEventUpcaster(eventCode, fromVersion, toVersion, transform));

      /// <summary>Registers an in-process <see cref="AuditLiveStream"/> exposed as both <see cref="IAuditLiveStream"/> and <see cref="IAuditSink"/>.</summary>
      public IAuditBuilder AddLiveStream(int defaultSubscriberCapacity = 256)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var hasStream = builder.Services.Any(static descriptor => descriptor.ServiceType == typeof(AuditLiveStream));

         builder.Services.TryAddSingleton(_ => new AuditLiveStream(defaultSubscriberCapacity));
         builder.Services.TryAddSingleton<IAuditLiveStream>(static provider => provider.GetRequiredService<AuditLiveStream>());

         if (!hasStream)
         {
            builder.Services.AddSingleton<IAuditSink>(static provider => provider.GetRequiredService<AuditLiveStream>());
         }

         return builder;
      }

      /// <summary>Registers a real-time <see cref="IAuditAnomalyRule"/>.</summary>
      public IAuditBuilder AddAnomalyRule(IAuditAnomalyRule rule)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(rule);

         builder.Services.AddSingleton(rule);
         return builder;
      }

      /// <summary>Registers an <see cref="IAuditAlertHandler"/> notified when anomaly rules trigger.</summary>
      public IAuditBuilder AddAlertHandler(IAuditAlertHandler handler)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(handler);

         builder.Services.AddSingleton(handler);
         return builder;
      }

      /// <summary>Registers <see cref="AuditAnomalyEngine"/> as an <see cref="IAuditSink"/> evaluating all registered anomaly rules.</summary>
      public IAuditBuilder UseAnomalyDetection(int maxRecentAlerts = 200)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var hasEngine = builder.Services.Any(static descriptor => descriptor.ServiceType == typeof(AuditAnomalyEngine));

         builder.Services.TryAddSingleton(provider => new AuditAnomalyEngine(
            rules: provider.GetServices<IAuditAnomalyRule>(),
            alertHandlers: provider.GetServices<IAuditAlertHandler>(),
            timeProvider: provider.GetService<AuditRecorderOptions>()?.TimeProvider,
            metrics: provider.GetRequiredService<AuditMetrics>(),
            maxRecentAlerts: maxRecentAlerts));

         if (!hasEngine)
         {
            builder.Services.AddSingleton<IAuditSink>(static provider => provider.GetRequiredService<AuditAnomalyEngine>());
         }

         return builder;
      }

      /// <summary>Registers a batch entity resolver and optional ID extractors for read-time hydration.</summary>
      public IAuditBuilder AddEntityResolver(
         IAuditBatchEntityResolver resolver,
         params IAuditEntityIdExtractor[] extractors)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(resolver);

         builder.Services.AddSingleton(resolver);

         for (var i = 0; i < extractors.Length; i++)
         {
            builder.Services.AddSingleton(extractors[i]);
         }

         return builder;
      }

      /// <summary>Registers a bounded TTL caching wrapper around <paramref name="resolver"/> along with optional ID extractors.</summary>
      public IAuditBuilder AddCachingEntityResolver(
         IAuditBatchEntityResolver resolver,
         TimeSpan? ttl = null,
         TimeSpan? negativeTtl = null,
         int maxEntries = 10_000,
         params IAuditEntityIdExtractor[] extractors)
      {
         ArgumentNullException.ThrowIfNull(resolver);

         var cached = new CachingAuditBatchEntityResolver(resolver, ttl, negativeTtl, maxEntries);
         return builder.AddEntityResolver(cached, extractors);
      }
   }
}
