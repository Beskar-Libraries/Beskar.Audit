using System.Buffers;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.TimeTravel;

/// <summary>
/// Point-in-time entity state reconstruction, snapshot delta comparison, and single-field history replay
/// over any <see cref="IAuditReader"/>.
/// </summary>
public static class AuditTimeTravel
{
   private const string EncryptedPrefix = "enc:v1:";
   private const string ErasedPlaceholder = "[ERASED]";
   private const string ProtectedPlaceholder = "[PERSONAL_DATA]";

   /// <summary>Replays chronological audit deltas to reconstruct an entity's exact state at <paramref name="asOfUtc"/>.</summary>
   public static async ValueTask<AuditStateSnapshot> ReconstructStateAtAsync(
      IAuditReader reader,
      AuditScopeKey scope,
      string targetId,
      DateTimeOffset asOfUtc,
      IReadOnlyList<string>? eventCodes = null,
      IAuditPersonalDataProtector? protector = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(reader);
      ArgumentException.ThrowIfNullOrWhiteSpace(targetId);

      if (scope.IsGlobal)
      {
         throw new ArgumentException("Scope must specify a non-empty ScopeId.", nameof(scope));
      }

      var query = new AuditQuery
      {
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         TargetId = targetId,
         ToUtc = asOfUtc,
         EventCodes = eventCodes,
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      var state = new Dictionary<string, AuditFieldValue>(StringComparer.OrdinalIgnoreCase);
      var lastSequence = AuditSequenceNumber.Genesis;
      AuditRecordId? lastRecordId = null;
      var appliedCount = 0;
      var isDeleted = false;
      DateTimeOffset? deletedAtUtc = null;

      await foreach (var record in reader.QueryAsync(query, ct).ConfigureAwait(false))
      {
         if (!record.ScopeKey.Equals(scope))
         {
            continue;
         }

         if (ApplyRecordToState(record, state, protector, ref isDeleted, ref deletedAtUtc))
         {
            appliedCount++;
            lastSequence = record.ScopeSequence;
            lastRecordId = record.Id;
         }
      }

      return new AuditStateSnapshot(
         scope,
         targetId,
         asOfUtc,
         lastSequence,
         lastRecordId,
         appliedCount,
         isDeleted,
         deletedAtUtc,
         state);
   }

   /// <summary>
   /// Compares an entity's reconstructed state at <paramref name="fromUtc"/> against <paramref name="toUtc"/>
   /// in a single forward scan when <paramref name="fromUtc"/> is less than or equal to <paramref name="toUtc"/>.
   /// </summary>
   public static async ValueTask<AuditStateDelta> CompareStatesAsync(
      IAuditReader reader,
      AuditScopeKey scope,
      string targetId,
      DateTimeOffset fromUtc,
      DateTimeOffset toUtc,
      IReadOnlyList<string>? eventCodes = null,
      IAuditPersonalDataProtector? protector = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(reader);
      ArgumentException.ThrowIfNullOrWhiteSpace(targetId);

      if (scope.IsGlobal)
      {
         throw new ArgumentException("Scope must specify a non-empty ScopeId.", nameof(scope));
      }

      AuditStateSnapshot fromSnapshot;
      AuditStateSnapshot toSnapshot;

      if (fromUtc <= toUtc)
      {
         (fromSnapshot, toSnapshot) = await ReconstructPairSinglePassAsync(
            reader,
            scope,
            targetId,
            fromUtc,
            toUtc,
            eventCodes,
            protector,
            ct).ConfigureAwait(false);
      }
      else
      {
         fromSnapshot = await ReconstructStateAtAsync(reader, scope, targetId, fromUtc, eventCodes, protector, ct).ConfigureAwait(false);
         toSnapshot = await ReconstructStateAtAsync(reader, scope, targetId, toUtc, eventCodes, protector, ct).ConfigureAwait(false);
      }

      return ComputeDelta(fromSnapshot, toSnapshot);
   }

   /// <summary>Returns the chronological mutation history of a single <paramref name="fieldName"/> on an entity.</summary>
   public static async ValueTask<IReadOnlyList<AuditFieldChangePoint>> GetFieldHistoryAsync(
      IAuditReader reader,
      AuditScopeKey scope,
      string targetId,
      string fieldName,
      DateTimeOffset? fromUtc = null,
      DateTimeOffset? toUtc = null,
      IAuditPersonalDataProtector? protector = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(reader);
      ArgumentException.ThrowIfNullOrWhiteSpace(targetId);
      ArgumentException.ThrowIfNullOrWhiteSpace(fieldName);

      if (scope.IsGlobal)
      {
         throw new ArgumentException("Scope must specify a non-empty ScopeId.", nameof(scope));
      }

      var query = new AuditQuery
      {
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         TargetId = targetId,
         FromUtc = fromUtc,
         ToUtc = toUtc,
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      var history = new List<AuditFieldChangePoint>();

      await foreach (var record in reader.QueryAsync(query, ct).ConfigureAwait(false))
      {
         if (!record.ScopeKey.Equals(scope))
         {
            continue;
         }

         if (record.PayloadUtf8.IsEmpty)
         {
            continue;
         }

         JsonDocument document;

         try
         {
            document = JsonDocument.Parse(record.PayloadUtf8);
         }
         catch (JsonException)
         {
            continue;
         }

         using (document)
         {
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
               continue;
            }

            if (document.RootElement.TryGetProperty("changes", out var changes)
               && changes.ValueKind == JsonValueKind.Object)
            {
               foreach (var property in changes.EnumerateObject())
               {
                  if (!string.Equals(property.Name, fieldName, StringComparison.OrdinalIgnoreCase)
                     || property.Value.ValueKind != JsonValueKind.Object)
                  {
                     continue;
                  }

                  AuditFieldValue? before = property.Value.TryGetProperty("before", out var beforeElement)
                     ? ToFieldValue(property.Name, beforeElement, protector)
                     : null;

                  AuditFieldValue? after = property.Value.TryGetProperty("after", out var afterElement)
                     ? ToFieldValue(property.Name, afterElement, protector)
                     : null;

                  history.Add(new AuditFieldChangePoint(
                     record.Id,
                     record.OccurredAtUtc,
                     record.ScopeSequence,
                     record.EventCode,
                     record.ActorId,
                     before,
                     after));
               }
            }
            else
            {
               foreach (var property in document.RootElement.EnumerateObject())
               {
                  if (!string.Equals(property.Name, fieldName, StringComparison.OrdinalIgnoreCase))
                  {
                     continue;
                  }

                  var value = ToFieldValue(property.Name, property.Value, protector);

                  history.Add(new AuditFieldChangePoint(
                     record.Id,
                     record.OccurredAtUtc,
                     record.ScopeSequence,
                     record.EventCode,
                     record.ActorId,
                     null,
                     value));
               }
            }
         }
      }

      return history;
   }

   private static async ValueTask<(AuditStateSnapshot From, AuditStateSnapshot To)> ReconstructPairSinglePassAsync(
      IAuditReader reader,
      AuditScopeKey scope,
      string targetId,
      DateTimeOffset fromUtc,
      DateTimeOffset toUtc,
      IReadOnlyList<string>? eventCodes,
      IAuditPersonalDataProtector? protector,
      CancellationToken ct)
   {
      var query = new AuditQuery
      {
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         TargetId = targetId,
         ToUtc = toUtc,
         EventCodes = eventCodes,
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      var state = new Dictionary<string, AuditFieldValue>(StringComparer.OrdinalIgnoreCase);
      var lastSequence = AuditSequenceNumber.Genesis;
      AuditRecordId? lastRecordId = null;
      var appliedCount = 0;
      var isDeleted = false;
      DateTimeOffset? deletedAtUtc = null;
      AuditStateSnapshot? fromSnapshot = null;

      await foreach (var record in reader.QueryAsync(query, ct).ConfigureAwait(false))
      {
         if (!record.ScopeKey.Equals(scope))
         {
            continue;
         }

         if (fromSnapshot is null && record.OccurredAtUtc > fromUtc)
         {
            fromSnapshot = new AuditStateSnapshot(
               scope,
               targetId,
               fromUtc,
               lastSequence,
               lastRecordId,
               appliedCount,
               isDeleted,
               deletedAtUtc,
               new Dictionary<string, AuditFieldValue>(state, StringComparer.OrdinalIgnoreCase));
         }

         if (ApplyRecordToState(record, state, protector, ref isDeleted, ref deletedAtUtc))
         {
            appliedCount++;
            lastSequence = record.ScopeSequence;
            lastRecordId = record.Id;
         }
      }

      var toSnapshot = new AuditStateSnapshot(
         scope,
         targetId,
         toUtc,
         lastSequence,
         lastRecordId,
         appliedCount,
         isDeleted,
         deletedAtUtc,
         state);

      fromSnapshot ??= new AuditStateSnapshot(
         scope,
         targetId,
         fromUtc,
         lastSequence,
         lastRecordId,
         appliedCount,
         isDeleted,
         deletedAtUtc,
         new Dictionary<string, AuditFieldValue>(state, StringComparer.OrdinalIgnoreCase));

      return (fromSnapshot, toSnapshot);
   }

   private static AuditStateDelta ComputeDelta(AuditStateSnapshot fromSnapshot, AuditStateSnapshot toSnapshot)
   {
      var diffs = new Dictionary<string, AuditFieldDiff>(StringComparer.OrdinalIgnoreCase);
      var allKeys = new HashSet<string>(fromSnapshot.Fields.Keys, StringComparer.OrdinalIgnoreCase);

      foreach (var key in toSnapshot.Fields.Keys)
      {
         allKeys.Add(key);
      }

      foreach (var key in allKeys)
      {
         var hasFrom = fromSnapshot.Fields.TryGetValue(key, out var fromValue);
         var hasTo = toSnapshot.Fields.TryGetValue(key, out var toValue);

         if (!hasFrom && hasTo)
         {
            diffs[key] = new AuditFieldDiff(null, toValue);
         }
         else if (hasFrom && !hasTo)
         {
            diffs[key] = new AuditFieldDiff(fromValue, null);
         }
         else if (!string.Equals(fromValue.RawJson, toValue.RawJson, StringComparison.Ordinal))
         {
            diffs[key] = new AuditFieldDiff(fromValue, toValue);
         }
      }

      return new AuditStateDelta(fromSnapshot, toSnapshot, diffs);
   }

   private static bool ApplyRecordToState(
      AuditRecord record,
      Dictionary<string, AuditFieldValue> state,
      IAuditPersonalDataProtector? protector,
      ref bool isDeleted,
      ref DateTimeOffset? deletedAtUtc)
   {
      if (record.PayloadUtf8.IsEmpty)
      {
         return false;
      }

      JsonDocument document;

      try
      {
         document = JsonDocument.Parse(record.PayloadUtf8);
      }
      catch (JsonException)
      {
         return false;
      }

      using (document)
      {
         if (document.RootElement.ValueKind != JsonValueKind.Object)
         {
            return false;
         }

         var isDeleteEvent = record.EventCode.EndsWith(".deleted", StringComparison.OrdinalIgnoreCase);

         if (document.RootElement.TryGetProperty("changes", out var changes)
            && changes.ValueKind == JsonValueKind.Object)
         {
            if (isDeleteEvent)
            {
               foreach (var property in changes.EnumerateObject())
               {
                  if (property.Value.ValueKind == JsonValueKind.Object
                     && !state.ContainsKey(property.Name)
                     && property.Value.TryGetProperty("before", out var beforeElement))
                  {
                     state[property.Name] = ToFieldValue(property.Name, beforeElement, protector);
                  }
               }

               isDeleted = true;
               deletedAtUtc = record.OccurredAtUtc;
               return true;
            }

            var anyApplied = false;

            foreach (var property in changes.EnumerateObject())
            {
               if (property.Value.ValueKind == JsonValueKind.Object
                  && property.Value.TryGetProperty("after", out var afterElement))
               {
                  state[property.Name] = ToFieldValue(property.Name, afterElement, protector);
                  anyApplied = true;
               }
            }

            if (anyApplied)
            {
               isDeleted = false;
               deletedAtUtc = null;
               return true;
            }
         }

         if (isDeleteEvent)
         {
            isDeleted = true;
            deletedAtUtc = record.OccurredAtUtc;
            return true;
         }

         var updated = false;

         foreach (var property in document.RootElement.EnumerateObject())
         {
            state[property.Name] = ToFieldValue(property.Name, property.Value, protector);
            updated = true;
         }

         if (updated)
         {
            isDeleted = false;
            deletedAtUtc = null;
         }

         return updated;
      }
   }

   private static AuditFieldValue ToFieldValue(
      string propertyName,
      JsonElement element,
      IAuditPersonalDataProtector? protector)
   {
      if (element.ValueKind == JsonValueKind.String)
      {
         var text = element.GetString();

         if (text is not null && text.StartsWith(EncryptedPrefix, StringComparison.Ordinal))
         {
            var resolved = ResolveProtectedString(propertyName, text, protector);
            return new AuditFieldValue(EncodeJsonString(resolved), JsonValueKind.String);
         }
      }
      else if (element.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
      {
         var raw = element.GetRawText();

         if (!raw.Contains(EncryptedPrefix, StringComparison.Ordinal) && raw.IndexOf('\\') < 0)
         {
            return new AuditFieldValue(raw, element.ValueKind);
         }

         return new AuditFieldValue(SanitizeContainerJson(propertyName, element, protector), element.ValueKind);
      }

      return new AuditFieldValue(element.GetRawText(), element.ValueKind);
   }

   private static string ResolveProtectedString(
      string propertyName,
      string protectedValue,
      IAuditPersonalDataProtector? protector)
      => protector is not null
         ? protector.Unprotect(propertyName, protectedValue) ?? ErasedPlaceholder
         : ProtectedPlaceholder;

   private static string SanitizeContainerJson(
      string propertyName,
      JsonElement element,
      IAuditPersonalDataProtector? protector)
   {
      var buffer = new ArrayBufferWriter<byte>(128);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         WriteSanitizedElement(writer, propertyName, element, protector);
         writer.Flush();
      }

      return Encoding.UTF8.GetString(buffer.WrittenSpan);
   }

   private static void WriteSanitizedElement(
      Utf8JsonWriter writer,
      string propertyName,
      JsonElement element,
      IAuditPersonalDataProtector? protector)
   {
      switch (element.ValueKind)
      {
         case JsonValueKind.String:
            var text = element.GetString();

            if (text is not null && text.StartsWith(EncryptedPrefix, StringComparison.Ordinal))
            {
               writer.WriteStringValue(ResolveProtectedString(propertyName, text, protector));
            }
            else
            {
               writer.WriteStringValue(text);
            }

            break;

         case JsonValueKind.Object:
            writer.WriteStartObject();

            foreach (var property in element.EnumerateObject())
            {
               writer.WritePropertyName(property.Name);
               WriteSanitizedElement(writer, property.Name, property.Value, protector);
            }

            writer.WriteEndObject();
            break;

         case JsonValueKind.Array:
            writer.WriteStartArray();

            foreach (var item in element.EnumerateArray())
            {
               WriteSanitizedElement(writer, propertyName, item, protector);
            }

            writer.WriteEndArray();
            break;

         default:
            element.WriteTo(writer);
            break;
      }
   }

   private static string EncodeJsonString(string value)
   {
      var buffer = new ArrayBufferWriter<byte>(value.Length + 16);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStringValue(value);
         writer.Flush();
      }

      return Encoding.UTF8.GetString(buffer.WrittenSpan);
   }
}
