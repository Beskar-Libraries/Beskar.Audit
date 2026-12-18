using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Audit.EntityFrameworkCore.DependencyInjection;

/// <summary>
/// Fluent <see cref="IAuditBuilder"/> extension members for registering EF Core audit sinks, readers,
/// subject key stores, outbox relays, and save-changes interceptors.
/// </summary>
public static class EfCoreAuditBuilderExtensions
{
   extension(IAuditBuilder builder)
   {
      /// <summary>
      /// Registers a singleton <see cref="EfCoreFactoryAuditSink{TContext}"/> backed by <see cref="IDbContextFactory{TContext}"/>
      /// (and optionally exposes <see cref="EfCoreAuditReader{TContext}"/> as <see cref="IAuditReader"/>,
      /// <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>).
      /// </summary>
      public IAuditBuilder AddEfCoreFactorySink<TContext>(
         Action<EfCoreAuditSinkOptions>? configure = null,
         bool registerAsReader = true)
         where TContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = new EfCoreAuditSinkOptions { AutoSaveChanges = true };
         configure?.Invoke(options);

         var alreadyRegistered = HasService(builder.Services, typeof(EfCoreFactoryAuditSink<TContext>));

         builder.Services.Replace(ServiceDescriptor.Singleton(provider => new EfCoreFactoryAuditSink<TContext>(
            provider.GetRequiredService<IDbContextFactory<TContext>>(),
            options,
            provider.GetService<IAuditHasher>(),
            provider.GetService<TimeProvider>())));

         if (!alreadyRegistered)
         {
            builder.Services.AddSingleton<IAuditSink>(static provider =>
               provider.GetRequiredService<EfCoreFactoryAuditSink<TContext>>());
         }

         if (registerAsReader)
         {
            builder.AddEfCoreReader<TContext>(useDbContextFactory: true);
         }

         return builder;
      }

      /// <summary>
      /// Registers a scoped <see cref="EfCoreAuditSink{TContext}"/> bound to the request's <typeparamref name="TContext"/>
      /// so audit rows enroll atomically in domain <c>SaveChangesAsync</c> transactions.
      /// </summary>
      public IAuditBuilder AddEfCoreScopedSink<TContext>(
         Action<EfCoreAuditSinkOptions>? configure = null,
         bool registerAsReader = true)
         where TContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = new EfCoreAuditSinkOptions { AutoSaveChanges = false };
         configure?.Invoke(options);

         var alreadyRegistered = HasService(builder.Services, typeof(EfCoreAuditSink<TContext>));

         builder.Services.Replace(ServiceDescriptor.Scoped(provider => new EfCoreAuditSink<TContext>(
            provider.GetRequiredService<TContext>(),
            options,
            provider.GetService<IAuditHasher>())));

         if (!alreadyRegistered)
         {
            builder.Services.AddScoped<IAuditSink>(static provider =>
               provider.GetRequiredService<EfCoreAuditSink<TContext>>());
         }

         PromoteToScoped(builder.Services, typeof(IAuditRecorder));

         if (registerAsReader)
         {
            builder.AddEfCoreReader<TContext>(useDbContextFactory: false);
         }

         return builder;
      }

      /// <summary>
      /// Registers <see cref="EfCoreAuditReader{TContext}"/> and exposes it as <see cref="IAuditReader"/>,
      /// <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>.
      /// </summary>
      public IAuditBuilder AddEfCoreReader<TContext>(bool useDbContextFactory = true)
         where TContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(builder);

         if (useDbContextFactory)
         {
            builder.Services.TryAddSingleton(static provider => new EfCoreAuditReader<TContext>(
               provider.GetRequiredService<IDbContextFactory<TContext>>(),
               provider.GetService<IAuditHasher>(),
               provider.GetService<TimeProvider>()));

            builder.Services.TryAddSingleton<IAuditReader>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());

            builder.Services.TryAddSingleton<IAuditPurgeable>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());

            builder.Services.TryAddSingleton<IAuditCheckpointStore>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());
         }
         else
         {
            builder.Services.TryAddScoped(static provider => new EfCoreAuditReader<TContext>(
               provider.GetRequiredService<TContext>(),
               provider.GetService<IAuditHasher>(),
               provider.GetService<TimeProvider>()));

            builder.Services.TryAddScoped<IAuditReader>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());

            builder.Services.TryAddScoped<IAuditPurgeable>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());

            builder.Services.TryAddScoped<IAuditCheckpointStore>(static provider =>
               provider.GetRequiredService<EfCoreAuditReader<TContext>>());

            PromoteToScoped(builder.Services, typeof(IAuditHydratedReader));
         }

         return builder;
      }

      /// <summary>
      /// Registers <see cref="EfCoreAuditSubjectKeyStore{TContext}"/> as the active <see cref="IAuditSubjectKeyStore"/>
      /// for durable GDPR crypto-shredding, optionally wrapped with a 32-byte AES-256-GCM Master KEK.
      /// </summary>
      public IAuditBuilder AddEfCoreSubjectKeyStore<TContext>(byte[]? masterKek32 = null)
         where TContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(builder);

         if (masterKek32 is not null && masterKek32.Length != 32)
         {
            throw new ArgumentException("Master KEK must be exactly 32 bytes.", nameof(masterKek32));
         }

         var keyCopy = masterKek32 is { Length: 32 } ? [.. masterKek32] : (byte[]?)null;

         builder.Services.Replace(ServiceDescriptor.Singleton(provider => new EfCoreAuditSubjectKeyStore<TContext>(
            provider.GetRequiredService<IDbContextFactory<TContext>>,
            keyCopy,
            provider.GetService<TimeProvider>())));

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditSubjectKeyStore>(static provider =>
            provider.GetRequiredService<EfCoreAuditSubjectKeyStore<TContext>>()));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="BeskarAuditSaveChangesInterceptor"/> as a singleton ready to attach to EF Core <c>DbContextOptionsBuilder</c>.
      /// </summary>
      public IAuditBuilder AddEfCoreSaveChangesInterceptor(Action<EfCoreAuditInterceptorOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = new EfCoreAuditInterceptorOptions();
         configure?.Invoke(options);

         builder.Services.TryAddSingleton(provider => new BeskarAuditSaveChangesInterceptor(
            provider.GetService<IAuditRedactor>(),
            provider.GetService<IAuditPersonalDataProtector>(),
            provider.GetService<IAuditHasher>(),
            provider.GetServices<IAuditContextEnricher>(),
            options));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="EfCoreAuditOutboxRelay{TContext}"/> delivering outbox rows to <paramref name="targetSink"/>.
      /// </summary>
      public IAuditBuilder AddEfCoreOutboxRelay<TContext>(
         IAuditSink targetSink,
         Action<EfCoreAuditOutboxRelayOptions>? configure = null)
         where TContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(targetSink);

         var options = new EfCoreAuditOutboxRelayOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton(provider => new EfCoreAuditOutboxRelay<TContext>(
            provider.GetRequiredService<IDbContextFactory<TContext>>(),
            targetSink,
            options));

         return builder;
      }
   }

   private static bool HasService(IServiceCollection services, Type serviceType)
   {
      for (var i = 0; i < services.Count; i++)
      {
         if (services[i].ServiceType == serviceType)
         {
            return true;
         }
      }

      return false;
   }

   private static void PromoteToScoped(IServiceCollection services, Type serviceType)
   {
      for (var i = 0; i < services.Count; i++)
      {
         var descriptor = services[i];

         if (descriptor.ServiceType != serviceType || descriptor.Lifetime != ServiceLifetime.Singleton)
         {
            continue;
         }

         if (descriptor.ImplementationFactory is not null)
         {
            services[i] = ServiceDescriptor.Scoped(serviceType, descriptor.ImplementationFactory);
         }
      }
   }
}
