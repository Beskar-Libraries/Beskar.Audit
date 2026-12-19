using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Helpers;

public sealed class ContractSampleAuditEvent : IAuditEvent<ContractSampleAuditEvent>
{
   public static string EventCode => "contract.sample";

   public static int EventVersion => 2;

   public static string EventCategory => "contract";

   public static AuditSeverity DefaultSeverity => AuditSeverity.Info;

   public required string Secret { get; init; }

   public AuditEventMetadata ExtractMetadata()
      => new("tenant", "t-1", "actor-1", "target-1", "subject-1");

   public void WritePayloadJson(
      Utf8JsonWriter writer,
      IAuditRedactor redactor,
      IAuditPersonalDataProtector? protector = null)
   {
      writer.WriteStartObject();

      var value = protector is null
         ? Secret
         : protector.Protect("subject-1", nameof(Secret), Secret);

      writer.WriteString("secret", value);
      writer.WriteEndObject();
   }

   public string? FormatMessage(IAuditRedactor redactor)
      => $"Sample:{Secret}";

   public static bool TryReadPayloadJson(
      ReadOnlySpan<byte> utf8Json,
      out ContractSampleAuditEvent value,
      IAuditPersonalDataProtector? protector = null)
   {
      try
      {
         using var doc = JsonDocument.Parse(utf8Json.ToArray());

         if (doc.RootElement.ValueKind != JsonValueKind.Object
            || !doc.RootElement.TryGetProperty("secret", out var prop)
            || prop.ValueKind != JsonValueKind.String)
         {
            value = default!;
            return false;
         }

         var raw = prop.GetString()!;
         var resolved = protector is null
            ? raw
            : protector.Unprotect(nameof(Secret), raw) ?? string.Empty;

         value = new ContractSampleAuditEvent { Secret = resolved };
         return true;
      }
      catch (JsonException)
      {
         value = default!;
         return false;
      }
   }
}
