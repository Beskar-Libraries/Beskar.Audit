using System.Buffers;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Reconstructed point-in-time state of an audited entity at <see cref="AsOfUtc"/>.
/// </summary>
public sealed record AuditStateSnapshot(
   AuditScopeKey Scope,
   string TargetId,
   DateTimeOffset AsOfUtc,
   AuditSequenceNumber LastAppliedSequence,
   AuditRecordId? LastAppliedRecordId,
   int AppliedEventCount,
   bool IsDeleted,
   DateTimeOffset? DeletedAtUtc,
   IReadOnlyDictionary<string, AuditFieldValue> Fields)
{
   /// <summary>Attempts to retrieve the reconstructed value of <paramref name="fieldName"/>.</summary>
   public bool TryGetField(string fieldName, out AuditFieldValue value)
      => Fields.TryGetValue(fieldName, out value);

   /// <summary>Serializes the reconstructed fields as a deterministically key-ordered JSON object.</summary>
   public string ToJson()
   {
      var keys = new string[Fields.Count];
      var index = 0;

      foreach (var key in Fields.Keys)
      {
         keys[index++] = key;
      }

      Array.Sort(keys, StringComparer.Ordinal);

      var buffer = new ArrayBufferWriter<byte>(256);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();

         for (var i = 0; i < keys.Length; i++)
         {
            var key = keys[i];
            var rawJson = Fields[key].RawJson;

            if (string.IsNullOrWhiteSpace(rawJson))
            {
               throw new JsonException($"Field '{key}' contains an empty or null raw JSON value.");
            }

            writer.WritePropertyName(key);
            writer.WriteRawValue(rawJson, skipInputValidation: false);
         }

         writer.WriteEndObject();
         writer.Flush();
      }

      return Encoding.UTF8.GetString(buffer.WrittenSpan);
   }
}
