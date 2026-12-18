using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Models;
using Beskar.Audit.Mqtt.Options;
using Beskar.Mqtt.Server;

namespace Beskar.Audit.Mqtt.Server;

/// <summary>
/// Ergonomic <see cref="MqttServer"/> extension members for attaching broker-side Beskar.Audit ingestion.
/// </summary>
public static class MqttAuditServerExtensions
{
   extension(MqttServer server)
   {
      /// <summary>
      /// Attaches an <see cref="MqttServerAuditBridge"/> to <c>server.Events.OnPublishIntercept</c>
      /// forwarding matching audit messages directly to <paramref name="targetSink"/>.
      /// </summary>
      public MqttServerAuditBridge AddAuditIngestion(
         IAuditSink targetSink,
         MqttServerAuditOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(server);
         ArgumentNullException.ThrowIfNull(targetSink);

         return new MqttServerAuditBridge(server, targetSink, options);
      }

      /// <summary>
      /// Attaches an <see cref="MqttServerAuditBridge"/> to <c>server.Events.OnPublishIntercept</c>
      /// invoking <paramref name="recordHandler"/> for each decoded audit record.
      /// </summary>
      public MqttServerAuditBridge AddAuditIngestion(
         Func<AuditRecord, MqttAuditReceiveMetadata, CancellationToken, ValueTask> recordHandler,
         MqttServerAuditOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(server);
         ArgumentNullException.ThrowIfNull(recordHandler);

         return new MqttServerAuditBridge(server, recordHandler, options);
      }
   }
}
