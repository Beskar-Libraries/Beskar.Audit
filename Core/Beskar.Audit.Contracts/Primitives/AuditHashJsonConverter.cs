using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// NativeAOT-safe <see cref="JsonConverter{T}"/> serializing <see cref="AuditHash"/> as a hexadecimal string.
/// </summary>
public sealed class AuditHashJsonConverter : JsonConverter<AuditHash>
{
   /// <inheritdoc />
   public override AuditHash Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
   {
      if (reader.TokenType == JsonTokenType.Null)
      {
         return AuditHash.Empty;
      }

      if (reader.TokenType != JsonTokenType.String)
      {
         throw new JsonException("Expected a hexadecimal string for AuditHash.");
      }

      var text = reader.GetString();

      if (string.IsNullOrEmpty(text))
      {
         return AuditHash.Empty;
      }

      if (AuditHash.TryParse(text, CultureInfo.InvariantCulture, out var result))
      {
         return result;
      }

      throw new JsonException("Invalid 64-character hexadecimal SHA-256 digest for AuditHash.");
   }

   /// <inheritdoc />
   public override void Write(Utf8JsonWriter writer, AuditHash value, JsonSerializerOptions options)
      => writer.WriteStringValue(value.Value);
}
