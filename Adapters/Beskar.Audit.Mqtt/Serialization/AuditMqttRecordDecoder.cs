using Beskar.Audit.Contracts.Models;
using Beskar.Mqtt.Common.Serialization;

namespace Beskar.Audit.Mqtt.Serialization;

/// <summary>
/// Zero-reflection <see cref="IMqttPayloadDecoder{T}"/> decoding a single UTF-8 JSON MQTT payload
/// into an <see cref="AuditRecord"/> for use with <c>IMqttClient.SubscribeStream</c> and <c>WaitForMessageAsync</c>.
/// </summary>
public sealed class AuditMqttRecordDecoder : IMqttPayloadDecoder<AuditRecord>
{
   /// <summary>Shared stateless singleton instance.</summary>
   public static AuditMqttRecordDecoder Instance { get; } = new();

   /// <inheritdoc />
   public AuditRecord Decode(ReadOnlyMemory<byte> payload)
   {
      if (!AuditMqttWireCodec.TryDeserializeRecord(payload.Span, out var record) || record is null)
      {
         throw new FormatException("MQTT payload could not be decoded as a valid Beskar.Audit record.");
      }

      return record;
   }
}
