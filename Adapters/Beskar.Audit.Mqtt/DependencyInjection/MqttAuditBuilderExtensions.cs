using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Receivers;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Mqtt.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Audit.Mqtt.DependencyInjection;

/// <summary>
/// Fluent <see cref="IAuditBuilder"/> extension members for registering MQTT audit sinks,
/// distributed MQTT live streams, and MQTT client receivers.
/// </summary>
public static class MqttAuditBuilderExtensions
{
   extension(IAuditBuilder builder)
   {
      /// <summary>
      /// Registers <see cref="MqttAuditSink"/> backed by the DI-registered <see cref="IMqttClient"/>.
      /// </summary>
      public IAuditBuilder AddMqttSink(Action<MqttAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var options = CreateSinkOptions(configure);
         var sinkKey = new object();

         builder.Services.AddKeyedSingleton(sinkKey, (provider, _) =>
            new MqttAuditSink(provider.GetRequiredService<IMqttClient>(), options));

         builder.Services.AddSingleton<IAuditSink>(provider =>
            provider.GetRequiredKeyedService<MqttAuditSink>(sinkKey));

         builder.Services.Replace(ServiceDescriptor.Singleton(provider =>
            provider.GetRequiredKeyedService<MqttAuditSink>(sinkKey)));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="MqttAuditSink"/> bound directly to an explicit <paramref name="client"/>.
      /// </summary>
      public IAuditBuilder AddMqttSink(
         IMqttClient client,
         Action<MqttAuditSinkOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(client);

         var options = CreateSinkOptions(configure);
         var sinkKey = new object();

         builder.Services.AddKeyedSingleton(sinkKey, (_, _) => new MqttAuditSink(client, options));

         builder.Services.AddSingleton<IAuditSink>(provider =>
            provider.GetRequiredKeyedService<MqttAuditSink>(sinkKey));

         builder.Services.Replace(ServiceDescriptor.Singleton(provider =>
            provider.GetRequiredKeyedService<MqttAuditSink>(sinkKey)));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="MqttAuditLiveStream"/> as the active <see cref="IAuditLiveStream"/>
      /// backed by the DI-registered <see cref="IMqttClient"/>.
      /// </summary>
      public IAuditBuilder AddMqttLiveStream(
         Action<MqttAuditSinkOptions>? configureSink = null,
         Action<MqttAuditReceiverOptions>? configureReceiver = null,
         int outboundBufferCapacity = 1024)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var sinkOptions = CreateSinkOptions(configureSink);
         var receiverOptions = CreateReceiverOptions(configureReceiver, sinkOptions);

         builder.Services.Replace(ServiceDescriptor.Singleton(provider => new MqttAuditLiveStream(
            provider.GetRequiredService<IMqttClient>(),
            sinkOptions,
            receiverOptions,
            outboundBufferCapacity)));

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditLiveStream>(static provider =>
            provider.GetRequiredService<MqttAuditLiveStream>()));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="MqttAuditLiveStream"/> as the active <see cref="IAuditLiveStream"/>
      /// bound directly to <paramref name="client"/>.
      /// </summary>
      public IAuditBuilder AddMqttLiveStream(
         IMqttClient client,
         Action<MqttAuditSinkOptions>? configureSink = null,
         Action<MqttAuditReceiverOptions>? configureReceiver = null,
         int outboundBufferCapacity = 1024)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(client);

         var sinkOptions = CreateSinkOptions(configureSink);
         var receiverOptions = CreateReceiverOptions(configureReceiver, sinkOptions);

         builder.Services.Replace(ServiceDescriptor.Singleton(_ => new MqttAuditLiveStream(
            client,
            sinkOptions,
            receiverOptions,
            outboundBufferCapacity)));

         builder.Services.Replace(ServiceDescriptor.Singleton<IAuditLiveStream>(static provider =>
            provider.GetRequiredService<MqttAuditLiveStream>()));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="MqttAuditClientReceiver"/> using the DI-registered <see cref="IMqttClient"/>
      /// and forwarding received audit records to <paramref name="targetSink"/>.
      /// </summary>
      public IAuditBuilder AddMqttClientReceiver(
         IAuditSink targetSink,
         Action<MqttAuditReceiverOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(targetSink);

         var options = new MqttAuditReceiverOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton(provider => new MqttAuditClientReceiver(
            provider.GetRequiredService<IMqttClient>(),
            targetSink,
            options));

         return builder;
      }

      /// <summary>
      /// Registers <see cref="MqttAuditClientReceiver"/> bound to <paramref name="client"/>
      /// and forwarding received audit records to <paramref name="targetSink"/>.
      /// </summary>
      public IAuditBuilder AddMqttClientReceiver(
         IMqttClient client,
         IAuditSink targetSink,
         Action<MqttAuditReceiverOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(client);
         ArgumentNullException.ThrowIfNull(targetSink);

         var options = new MqttAuditReceiverOptions();
         configure?.Invoke(options);

         builder.Services.AddSingleton(_ => new MqttAuditClientReceiver(client, targetSink, options));

         return builder;
      }
   }

   private static MqttAuditSinkOptions CreateSinkOptions(Action<MqttAuditSinkOptions>? configure)
   {
      var options = new MqttAuditSinkOptions();
      configure?.Invoke(options);

      return options;
   }

   private static MqttAuditReceiverOptions CreateReceiverOptions(
      Action<MqttAuditReceiverOptions>? configure,
      MqttAuditSinkOptions sinkOptions)
   {
      var options = new MqttAuditReceiverOptions
      {
         TopicConvention = sinkOptions.TopicConvention,
         HmacSecret = sinkOptions.HmacSecret,
         SignatureHeaderName = sinkOptions.SignatureHeaderName
      };

      configure?.Invoke(options);

      return options;
   }
}
