using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// NativeAOT-safe <see cref="JsonConverter{T}"/> serializing <see cref="AuditCursor"/> as its opaque Base64Url string.
/// </summary>
public sealed class AuditCursorJsonConverter : JsonConverter<AuditCursor>
{
   /// <inheritdoc />
   public override AuditCursor Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
   {
      if (reader.TokenType != JsonTokenType.String)
      {
         throw new JsonException("Expected an encoded Base64Url string for AuditCursor.");
      }

      var text = reader.GetString();

      if (AuditCursor.TryParse(text, CultureInfo.InvariantCulture, out var result))
      {
         return result;
      }

      throw new JsonException("Invalid Beskar.Audit keyset cursor.");
   }

   /// <inheritdoc />
   public override void Write(Utf8JsonWriter writer, AuditCursor value, JsonSerializerOptions options)
   {
      Span<char> buffer = stackalloc char[AuditCursor.EncodedCharLength];
      value.TryFormat(buffer, out var written, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture);
      writer.WriteStringValue(buffer[..written]);
   }
}
