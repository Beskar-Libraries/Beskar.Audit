using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Resilience;
using Beskar.Audit.Sinks.Routing;
using Beskar.Audit.Sinks.Shaping;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Audit.Sinks.DependencyInjection;

/// <summary>
/// Fluent <see cref="IAuditBuilder"/> extension members for registering built-in Beskar.Audit sinks.
/// </summary>
public static class AuditSinksBuilderExtensions
{
   extension(IAuditBuilder builder)
   {
      /// <summary>Registers <see cref="NullAuditSink.Instance"/> as an <see cref="IAuditSink"/>.</summary>
      public IAuditBuilder AddNullSink()
      {
         ArgumentNullException.ThrowIfNull(builder);

         builder.Services.AddSingleton<IAuditSink>(NullAuditSink.Instance);
         return builder;
      }

      /// <summary>
      /// Registers an <see cref="InMemoryAuditSink"/> (and optionally exposes it as <see cref="IAuditReader"/>,
      /// <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>).
      /// </summary>
      public IAuditBuilder AddInMemorySink(int maxRecords = 0, bool registerAsReader = true)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var hasExisting = builder.Services.Any(static d => !d.IsKeyedService && d.ServiceType == typeof(InMemoryAuditSink));

         if (!hasExisting)
         {
            builder.Services.AddSingleton(provider =>
               new InMemoryAuditSink(maxRecords, provider.GetService<IAuditHasher>()));

            builder.Services.AddSingleton<IAuditSink>(static provider => provider.GetRequiredService<InMemoryAuditSink>());

            if (registerAsReader)
            {
               builder.Services.TryAddSingleton<IAuditReader>(static provider => provider.GetRequiredService<InMemoryAuditSink>());
               builder.Services.TryAddSingleton<IAuditPurgeable>(static provider => provider.GetRequiredService<InMemoryAuditSink>());
               builder.Services.TryAddSingleton<IAuditCheckpointStore>(static provider => provider.GetRequiredService<InMemoryAuditSink>());
            }
         }
         else
         {
            var key = new object();

            builder.Services.AddKeyedSingleton<InMemoryAuditSink>(
               key,
               (provider, _) => new InMemoryAuditSink(maxRecords, provider.GetService<IAuditHasher>()));

            builder.Services.AddSingleton<IAuditSink>(provider =>
               provider.GetRequiredKeyedService<InMemoryAuditSink>(key));

            if (registerAsReader)
            {
               builder.Services.TryAddSingleton<IAuditReader>(provider =>
                  provider.GetRequiredKeyedService<InMemoryAuditSink>(key));

               builder.Services.TryAddSingleton<IAuditPurgeable>(provider =>
                  provider.GetRequiredKeyedService<InMemoryAuditSink>(key));

               builder.Services.TryAddSingleton<IAuditCheckpointStore>(provider =>
                  provider.GetRequiredKeyedService<InMemoryAuditSink>(key));
            }
         }

         return builder;
      }

      /// <summary>
      /// Registers a rolling NDJSON <see cref="FileAuditSink"/> configured by <paramref name="configure"/>.
      /// </summary>
      public IAuditBuilder AddFileSink(
         Action<FileAuditSinkOptions> configure,
         bool registerAsReader = true)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(configure);

         var options = new FileAuditSinkOptions { DirectoryPath = string.Empty };
         configure(options);

         var hasExisting = builder.Services.Any(static d => !d.IsKeyedService && d.ServiceType == typeof(FileAuditSink));

         if (!hasExisting)
         {
            builder.Services.AddSingleton(provider =>
               new FileAuditSink(options, provider.GetService<IAuditHasher>()));

            builder.Services.AddSingleton<IAuditSink>(static provider => provider.GetRequiredService<FileAuditSink>());
            builder.Services.AddSingleton<IAuditFlushableSink>(static provider => provider.GetRequiredService<FileAuditSink>());

            if (registerAsReader)
            {
               builder.Services.TryAddSingleton<IAuditReader>(static provider => provider.GetRequiredService<FileAuditSink>());
               builder.Services.TryAddSingleton<IAuditPurgeable>(static provider => provider.GetRequiredService<FileAuditSink>());
            }
         }
         else
         {
            var key = new object();

            builder.Services.AddKeyedSingleton<FileAuditSink>(
               key,
               (provider, _) => new FileAuditSink(options, provider.GetService<IAuditHasher>()));

            builder.Services.AddSingleton<IAuditSink>(provider =>
               provider.GetRequiredKeyedService<FileAuditSink>(key));

            builder.Services.AddSingleton<IAuditFlushableSink>(provider =>
               provider.GetRequiredKeyedService<FileAuditSink>(key));

            if (registerAsReader)
            {
               builder.Services.TryAddSingleton<IAuditReader>(provider =>
                  provider.GetRequiredKeyedService<FileAuditSink>(key));

               builder.Services.TryAddSingleton<IAuditPurgeable>(provider =>
                  provider.GetRequiredKeyedService<FileAuditSink>(key));
            }
         }

         return builder;
      }

      /// <summary>Registers a rolling NDJSON <see cref="FileAuditSink"/> targeting <paramref name="directoryPath"/>.</summary>
      public IAuditBuilder AddFileSink(
         string directoryPath,
         string filePrefix = "audit",
         long maxFileSizeBytes = 32 * 1024 * 1024,
         bool registerAsReader = true)
         => builder.AddFileSink(
            options =>
            {
               options.DirectoryPath = directoryPath;
               options.FilePrefix = filePrefix;
               options.MaxFileSizeBytes = maxFileSizeBytes;
            },
            registerAsReader);

      /// <summary>Registers a signed HTTP <see cref="WebhookAuditSink"/> configured by <paramref name="configure"/>.</summary>
      public IAuditBuilder AddWebhookSink(Action<WebhookAuditSinkOptions> configure)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(configure);

         var options = new WebhookAuditSinkOptions { Endpoint = null! };
         configure(options);

         builder.Services.AddSingleton<IAuditSink>(_ => new WebhookAuditSink(options));
         return builder;
      }

      /// <summary>Registers a signed HTTP <see cref="WebhookAuditSink"/> posting to <paramref name="endpoint"/>.</summary>
      public IAuditBuilder AddWebhookSink(Uri endpoint, string? hmacSecret = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(endpoint);

         builder.Services.AddSingleton<IAuditSink>(_ => new WebhookAuditSink(endpoint, hmacSecret));
         return builder;
      }

      /// <summary>Registers a <see cref="FilteredAuditSink"/> wrapping <paramref name="inner"/>.</summary>
      public IAuditBuilder AddFilteredSink(IAuditSink inner, Func<AuditRecord, bool> predicate)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(inner);
         ArgumentNullException.ThrowIfNull(predicate);

         builder.Services.AddSingleton<IAuditSink>(new FilteredAuditSink(inner, predicate));
         return builder;
      }

      /// <summary>Registers a <see cref="BufferedAuditSink"/> wrapping <paramref name="inner"/>.</summary>
      public IAuditBuilder AddBufferedSink(
         IAuditSink inner,
         Action<BufferedAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(inner);

         var options = new BufferedAuditSinkOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton<IAuditSink>(_ => new BufferedAuditSink(inner, options));
         return builder;
      }

      /// <summary>Registers a multi-core <see cref="ShardedBufferedAuditSink"/> wrapping <paramref name="inner"/>.</summary>
      public IAuditBuilder AddShardedBufferedSink(
         IAuditSink inner,
         Action<ShardedBufferedAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(inner);

         var options = new ShardedBufferedAuditSinkOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton<IAuditSink>(provider =>
            new ShardedBufferedAuditSink(inner, options, provider.GetService<IAuditHasher>() ?? DefaultAuditHasher.Instance));

         return builder;
      }

      /// <summary>Registers a <see cref="SamplingAuditSink"/> wrapping <paramref name="inner"/>.</summary>
      public IAuditBuilder AddSamplingSink(
         IAuditSink inner,
         Action<SamplingAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(inner);

         var options = new SamplingAuditSinkOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton<IAuditSink>(new SamplingAuditSink(inner, options));
         return builder;
      }

      /// <summary>Registers a <see cref="BurstDeduplicatingAuditSink"/> wrapping <paramref name="inner"/>.</summary>
      public IAuditBuilder AddBurstDeduplicatingSink(
         IAuditSink inner,
         Action<BurstDeduplicatingAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(inner);

         var options = new BurstDeduplicatingAuditSinkOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton<IAuditSink>(_ => new BurstDeduplicatingAuditSink(inner, options));
         return builder;
      }

      /// <summary>Registers a <see cref="ResilientAuditSink"/> wrapping <paramref name="primary"/>.</summary>
      public IAuditBuilder AddResilientSink(
         IAuditSink primary,
         Action<ResilientAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(primary);

         var options = new ResilientAuditSinkOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton<IAuditSink>(_ => new ResilientAuditSink(primary, options));
         return builder;
      }
   }
}
