using System.Globalization;
using System.Text.Json;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// NativeAOT-safe typed JSON value captured inside a reconstructed point-in-time audit snapshot.
/// </summary>
public readonly record struct AuditFieldValue(string RawJson, JsonValueKind Kind)
{
   /// <summary>Gets whether this value represents JSON null or undefined.</summary>
   public bool IsNull => Kind is JsonValueKind.Null or JsonValueKind.Undefined;

   /// <summary>Unescapes and returns the string representation of this JSON value.</summary>
   public string? AsString()
   {
      if (IsNull)
      {
         return null;
      }

      if (Kind == JsonValueKind.String)
      {
         if (string.IsNullOrEmpty(RawJson))
         {
            return null;
         }

         try
         {
            using var doc = JsonDocument.Parse(RawJson);
            return doc.RootElement.ValueKind == JsonValueKind.String
               ? doc.RootElement.GetString()
               : RawJson;
         }
         catch (JsonException)
         {
            return RawJson;
         }
      }

      return RawJson;
   }

   /// <summary>Attempts to parse this numeric JSON value as a 64-bit integer.</summary>
   public long? AsInt64()
      => Kind == JsonValueKind.Number
         && long.TryParse(RawJson.AsSpan(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
         ? value
         : null;

   /// <summary>Attempts to parse this numeric JSON value as a double-precision float.</summary>
   public double? AsDouble()
      => Kind == JsonValueKind.Number
         && double.TryParse(RawJson.AsSpan(), NumberStyles.Float, CultureInfo.InvariantCulture, out var value)
         && double.IsFinite(value)
         ? value
         : null;

   /// <summary>Returns the boolean value when <see cref="Kind"/> is true or false.</summary>
   public bool? AsBoolean()
      => Kind switch
      {
         JsonValueKind.True => true,
         JsonValueKind.False => false,
         _ => null
      };

   /// <inheritdoc />
   public override string ToString()
      => AsString() ?? "null";
}
