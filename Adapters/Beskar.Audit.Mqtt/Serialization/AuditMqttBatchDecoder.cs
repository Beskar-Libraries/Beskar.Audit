using Beskar.Audit.Contracts.Models;
using Beskar.Mqtt.Common.Serialization;

namespace Beskar.Audit.Mqtt.Serialization;

/// <summary>
/// Zero-reflection <see cref="IMqttPayloadDecoder{T}"/> decoding either a single UTF-8 JSON audit record
/// or an NDJSON batch payload into a read-only list of <see cref="AuditRecord"/> instances.
/// </summary>
public sealed class AuditMqttBatchDecoder : IMqttPayloadDecoder<IReadOnlyList<AuditRecord>>
{
   /// <summary>Shared stateless singleton instance.</summary>
   public static AuditMqttBatchDecoder Instance { get; } = new();

   /// <inheritdoc />
   public IReadOnlyList<AuditRecord> Decode(ReadOnlyMemory<byte> payload)
   {
      var records = new List<AuditRecord>(4);

      if (!AuditMqttWireCodec.TryDeserializePayload(payload.Span, records, out _))
      {
         throw new FormatException("MQTT payload could not be decoded as valid Beskar.Audit JSON or NDJSON.");
      }

      return records;
   }
}
