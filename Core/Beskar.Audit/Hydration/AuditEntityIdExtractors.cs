using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Built-in zero-reflection <see cref="IAuditEntityIdExtractor"/> factories for record fields, extras, and UTF-8 JSON payloads.
/// </summary>
public static class AuditEntityIdExtractors
{
   /// <summary>Extracts <see cref="AuditRecord.ActorId"/> under <paramref name="entityType"/>.</summary>
   public static IAuditEntityIdExtractor Actor(string entityType = "user")
      => new DelegateAuditEntityIdExtractor(entityType, static (record, set) =>
      {
         if (!string.IsNullOrEmpty(record.ActorId))
         {
            set.Add(record.ActorId);
         }
      });

   /// <summary>Extracts <see cref="AuditRecord.TargetId"/> under <paramref name="entityType"/>.</summary>
   public static IAuditEntityIdExtractor Target(string entityType = "user")
      => new DelegateAuditEntityIdExtractor(entityType, static (record, set) =>
      {
         if (!string.IsNullOrEmpty(record.TargetId))
         {
            set.Add(record.TargetId);
         }
      });

   /// <summary>Extracts both <see cref="AuditRecord.ActorId"/> and <see cref="AuditRecord.TargetId"/> under <paramref name="entityType"/>.</summary>
   public static IAuditEntityIdExtractor ActorAndTarget(string entityType = "user")
      => new DelegateAuditEntityIdExtractor(entityType, static (record, set) =>
      {
         if (!string.IsNullOrEmpty(record.ActorId))
         {
            set.Add(record.ActorId);
         }

         if (!string.IsNullOrEmpty(record.TargetId))
         {
            set.Add(record.TargetId);
         }
      });

   /// <summary>Extracts <see cref="AuditRecord.SubjectId"/> under <paramref name="entityType"/>.</summary>
   public static IAuditEntityIdExtractor Subject(string entityType = "user")
      => new DelegateAuditEntityIdExtractor(entityType, static (record, set) =>
      {
         if (!string.IsNullOrEmpty(record.SubjectId))
         {
            set.Add(record.SubjectId);
         }
      });

   /// <summary>Extracts <see cref="AuditRecord.ScopeId"/> optionally filtered to <paramref name="onlyForScopeType"/>.</summary>
   public static IAuditEntityIdExtractor Scope(string entityType, string? onlyForScopeType = null)
      => new DelegateAuditEntityIdExtractor(entityType, (record, set) =>
      {
         if (!string.IsNullOrEmpty(record.ScopeId)
            && (onlyForScopeType is null
               || string.Equals(record.ScopeType, onlyForScopeType, StringComparison.OrdinalIgnoreCase)))
         {
            set.Add(record.ScopeId);
         }
      });

   /// <summary>Extracts a top-level string or numeric property from <see cref="AuditRecord.ExtraUtf8"/>.</summary>
   public static IAuditEntityIdExtractor ExtraField(string entityType, string extraFieldName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(extraFieldName);

      return new DelegateAuditEntityIdExtractor(entityType, (record, set) =>
      {
         if (record.TryGetExtraString(extraFieldName.AsSpan(), out var value)
            && !string.IsNullOrEmpty(value))
         {
            set.Add(value);
         }
      });
   }

   /// <summary>Extracts a top-level scalar property from <see cref="AuditRecord.PayloadUtf8"/> without reflection.</summary>
   public static IAuditEntityIdExtractor PayloadField(
      string entityType,
      string payloadPropertyName,
      string? onlyForEventCode = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(payloadPropertyName);

      return new DelegateAuditEntityIdExtractor(entityType, (record, set) =>
      {
         if (onlyForEventCode is not null
            && !string.Equals(record.EventCode, onlyForEventCode, StringComparison.Ordinal))
         {
            return;
         }

         if (TryReadTopLevelScalar(record.PayloadUtf8.Span, payloadPropertyName.AsSpan(), out var value)
            && !string.IsNullOrEmpty(value))
         {
            set.Add(value);
         }
      });
   }

   /// <summary>Creates a custom entity identifier extractor using <paramref name="collect"/>.</summary>
   public static IAuditEntityIdExtractor Custom(
      string entityType,
      Action<AuditRecord, HashSet<string>> collect)
      => new DelegateAuditEntityIdExtractor(entityType, collect);

   private static bool TryReadTopLevelScalar(
      ReadOnlySpan<byte> utf8,
      ReadOnlySpan<char> propertyName,
      out string? value)
   {
      value = null;

      if (utf8.IsEmpty)
      {
         return false;
      }

      try
      {
         var reader = new Utf8JsonReader(utf8);

         if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
         {
            return false;
         }

         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
               break;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
               continue;
            }

            var isMatch = reader.ValueTextEquals(propertyName);

            if (!reader.Read())
            {
               break;
            }

            if (isMatch)
            {
               value = reader.TokenType switch
               {
                  JsonTokenType.String => reader.GetString(),
                  JsonTokenType.Number => Encoding.UTF8.GetString(reader.ValueSpan),
                  _ => null
               };
               return value is not null;
            }

            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
               reader.Skip();
            }
         }
      }
      catch (JsonException)
      {
         value = null;
         return false;
      }

      return false;
   }
}
