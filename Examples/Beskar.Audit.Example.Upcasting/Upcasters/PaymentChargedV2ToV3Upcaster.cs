using System.Buffers;
using System.Text.Json;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Example.Upcasting.Events;

namespace Beskar.Audit.Example.Upcasting.Upcasters;

public sealed class PaymentChargedV2ToV3Upcaster : IAuditEventUpcaster
{
   public string EventCode => PaymentChargedEvent.EventCode;

   public int FromVersion => 2;

   public int ToVersion => 3;

   public ReadOnlyMemory<byte> Upcast(ReadOnlySpan<byte> utf8Json)
   {
      using var doc = JsonDocument.Parse(utf8Json.ToArray());
      var root = doc.RootElement;

      var amountCents = root.TryGetProperty("amountCents", out var centsProp)
         ? centsProp.GetInt64()
         : 0L;

      var hasCurrency = root.TryGetProperty("currency", out _);
      var buffer = new ArrayBufferWriter<byte>(256);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();

         foreach (var prop in root.EnumerateObject())
         {
            if (prop.NameEquals("amountCents"))
            {
               continue;
            }

            prop.WriteTo(writer);
         }

         writer.WriteNumber("amount"u8, amountCents / 100m);

         if (!hasCurrency)
         {
            writer.WriteString("currency"u8, "USD");
         }

         writer.WriteEndObject();
         writer.Flush();
      }

      return buffer.WrittenSpan.ToArray();
   }
}
