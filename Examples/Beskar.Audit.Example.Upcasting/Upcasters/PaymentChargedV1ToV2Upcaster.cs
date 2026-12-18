using System.Buffers;
using System.Text.Json;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Example.Upcasting.Events;

namespace Beskar.Audit.Example.Upcasting.Upcasters;

public sealed class PaymentChargedV1ToV2Upcaster : IAuditEventUpcaster
{
   public string EventCode => PaymentChargedEvent.EventCode;

   public int FromVersion => 1;

   public int ToVersion => 2;

   public ReadOnlyMemory<byte> Upcast(ReadOnlySpan<byte> utf8Json)
   {
      using var doc = JsonDocument.Parse(utf8Json.ToArray());
      var root = doc.RootElement;

      var fullName = root.TryGetProperty("customerName", out var nameProp)
         ? nameProp.GetString() ?? string.Empty
         : string.Empty;

      var splitIndex = fullName.IndexOf(' ');
      var firstName = splitIndex > 0 ? fullName[..splitIndex] : fullName;
      var lastName = splitIndex > 0 ? fullName[(splitIndex + 1)..] : string.Empty;

      var buffer = new ArrayBufferWriter<byte>(256);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();

         foreach (var prop in root.EnumerateObject())
         {
            if (prop.NameEquals("customerName"))
            {
               continue;
            }

            prop.WriteTo(writer);
         }

         writer.WriteString("customerFirstName"u8, firstName);
         writer.WriteString("customerLastName"u8, lastName);
         writer.WriteEndObject();
         writer.Flush();
      }

      return buffer.WrittenSpan.ToArray();
   }
}
