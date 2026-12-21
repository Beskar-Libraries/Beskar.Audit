using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace Beskar.Audit.PostgreSql.DependencyInjection;

/// <summary>
/// Fluent <see cref="IAuditBuilder"/> extension members for registering native PostgreSQL binary <c>COPY</c>
/// audit sinks and query/checkpoint/retention readers.
/// </summary>
public static class PostgresAuditBuilderExtensions
{
   extension(IAuditBuilder builder)
   {
      /// <summary>
      /// Registers <see cref="PostgresCopyAuditSink"/> using the DI-registered <see cref="NpgsqlDataSource"/>
      /// and optionally registers <see cref="PostgresAuditReader"/> as <see cref="IAuditReader"/>,
      /// <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>.
      /// </summary>
      public IAuditBuilder AddPostgresCopySink(
         Action<PostgresAuditSchemaOptions>? configure = null,
         bool registerAsReader = true)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = CreateOptions(configure);
         var sinkKey = new object();

         builder.Services.AddKeyedSingleton(sinkKey, (provider, _) => new PostgresCopyAuditSink(
            provider.GetRequiredService<NpgsqlDataSource>(),
            options));

         builder.Services.AddSingleton<IAuditSink>(provider =>
            provider.GetRequiredKeyedService<PostgresCopyAuditSink>(sinkKey));

         builder.Services.Replace(ServiceDescriptor.Singleton(provider =>
            provider.GetRequiredKeyedService<PostgresCopyAuditSink>(sinkKey)));

         if (registerAsReader)
         {
            RegisterReaderFromDi(builder.Services, options);
         }

         return builder;
      }

      /// <summary>
      /// Registers an <see cref="NpgsqlDataSource"/> for <paramref name="connectionString"/>
      /// together with <see cref="PostgresCopyAuditSink"/> and optional <see cref="PostgresAuditReader"/>.
      /// </summary>
      public IAuditBuilder AddPostgresCopySink(
         string connectionString,
         Action<PostgresAuditSchemaOptions>? configure = null,
         bool registerAsReader = true)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

         var options = CreateOptions(configure);
         var dataSourceKey = new object();
         var sinkKey = new object();

         builder.Services.AddKeyedSingleton(dataSourceKey, (_, _) => NpgsqlDataSource.Create(connectionString));
         builder.Services.TryAddSingleton(provider => provider.GetRequiredKeyedService<NpgsqlDataSource>(dataSourceKey));

         builder.Services.AddKeyedSingleton(sinkKey, (provider, _) => new PostgresCopyAuditSink(
            provider.GetRequiredKeyedService<NpgsqlDataSource>(dataSourceKey),
            options));

         builder.Services.AddSingleton<IAuditSink>(provider =>
            provider.GetRequiredKeyedService<PostgresCopyAuditSink>(sinkKey));

         builder.Services.Replace(ServiceDescriptor.Singleton(provider =>
            provider.GetRequiredKeyedService<PostgresCopyAuditSink>(sinkKey)));

         if (registerAsReader)
         {
            builder.Services.TryAddSingleton(provider => new PostgresAuditReader(
               provider.GetRequiredKeyedService<NpgsqlDataSource>(dataSourceKey),
               options,
               provider.GetService<IAuditHasher>(),
               provider.GetService<TimeProvider>()));

            RegisterReaderInterfaces(builder.Services);
         }

         return builder;
      }

      /// <summary>
      /// Registers <see cref="PostgresCopyAuditSink"/> (and optionally <see cref="PostgresAuditReader"/>)
      /// bound directly to an explicit <paramref name="dataSource"/> instance.
      /// </summary>
      public IAuditBuilder AddPostgresCopySink(
         NpgsqlDataSource dataSource,
         Action<PostgresAuditSchemaOptions>? configure = null,
         bool registerAsReader = true)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(dataSource);

         var options = CreateOptions(configure);
         var sink = new PostgresCopyAuditSink(dataSource, options);

         builder.Services.AddSingleton<IAuditSink>(sink);
         builder.Services.Replace(ServiceDescriptor.Singleton(sink));

         if (registerAsReader)
         {
            RegisterReaderForDataSource(builder.Services, dataSource, options);
         }

         return builder;
      }

      /// <summary>
      /// Registers <see cref="PostgresAuditReader"/> backed by the DI-registered <see cref="NpgsqlDataSource"/>
      /// and exposes it as <see cref="IAuditReader"/>, <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>.
      /// </summary>
      public IAuditBuilder AddPostgresReader(Action<PostgresAuditSchemaOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = CreateOptions(configure);
         RegisterReaderFromDi(builder.Services, options);

         return builder;
      }

      /// <summary>
      /// Registers <see cref="PostgresAuditReader"/> backed by an explicit <paramref name="dataSource"/>
      /// and exposes it as <see cref="IAuditReader"/>, <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>.
      /// </summary>
      public IAuditBuilder AddPostgresReader(
         NpgsqlDataSource dataSource,
         Action<PostgresAuditSchemaOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(dataSource);

         var options = CreateOptions(configure);
         RegisterReaderForDataSource(builder.Services, dataSource, options);

         return builder;
      }
   }

   private static PostgresAuditSchemaOptions CreateOptions(Action<PostgresAuditSchemaOptions>? configure)
   {
      var options = new PostgresAuditSchemaOptions();
      configure?.Invoke(options);

      return options;
   }

   private static void RegisterReaderFromDi(IServiceCollection services, PostgresAuditSchemaOptions options)
   {
      services.TryAddSingleton(provider => new PostgresAuditReader(
         provider.GetRequiredService<NpgsqlDataSource>(),
         options,
         provider.GetService<IAuditHasher>(),
         provider.GetService<TimeProvider>()));

      RegisterReaderInterfaces(services);
   }

   private static void RegisterReaderForDataSource(
      IServiceCollection services,
      NpgsqlDataSource dataSource,
      PostgresAuditSchemaOptions options)
   {
      services.TryAddSingleton(provider => new PostgresAuditReader(
         dataSource,
         options,
         provider.GetService<IAuditHasher>(),
         provider.GetService<TimeProvider>()));

      RegisterReaderInterfaces(services);
   }

   private static void RegisterReaderInterfaces(IServiceCollection services)
   {
      services.TryAddSingleton<IAuditReader>(static provider =>
         provider.GetRequiredService<PostgresAuditReader>());

      services.TryAddSingleton<IAuditPurgeable>(static provider =>
         provider.GetRequiredService<PostgresAuditReader>());

      services.TryAddSingleton<IAuditCheckpointStore>(static provider =>
         provider.GetRequiredService<PostgresAuditReader>());
   }
}
