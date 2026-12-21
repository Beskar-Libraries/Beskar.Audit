using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

public sealed partial class BeskarAuditSaveChangesInterceptor
{
   private const int InitialDiffBufferCapacity = 256;
   private const int StackPropertyNameThreshold = 128;

   private const string ErasedPlaceholder = "[ERASED]";

   private byte[]? BuildEntityDiffPayload(
      EntityEntry entry,
      EntityState effectiveState,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies,
      List<EntityEntry>? deletedOwnedEntries,
      string? subjectId,
      out int changedCount)
   {
      var isModified = effectiveState == EntityState.Modified;
      var hasOwnedReferences = HasOwnedReferenceNavigations(entry.Metadata);
      var hasTrackedValueDiff = isModified && HasTrackedValueDifference(
         entry,
         policies,
         hasOwnedReferences,
         deletedOwnedEntries);

      var buffer = new ArrayBufferWriter<byte>(InitialDiffBufferCapacity);
      changedCount = 0;

      using var writer = new Utf8JsonWriter(buffer);

      writer.WriteStartObject();
      writer.WritePropertyName("changes"u8);
      writer.WriteStartObject();

      foreach (var property in entry.Properties)
      {
         var policy = ResolveMemberPolicy(property.Metadata, policies);

         if (ShouldOmitProperty(policy))
         {
            continue;
         }

         object? before;
         object? after;

         if (isModified)
         {
            if (!property.IsModified)
            {
               continue;
            }

            if (hasTrackedValueDiff)
            {
               if (ArePropertyValuesEqual(property.OriginalValue, property.CurrentValue))
               {
                  continue;
               }

               before = property.OriginalValue;
               after = property.CurrentValue;
            }
            else
            {
               if (property.Metadata.IsPrimaryKey())
               {
                  continue;
               }

               before = !ArePropertyValuesEqual(property.OriginalValue, property.CurrentValue)
                  ? property.OriginalValue
                  : null;
               after = property.CurrentValue;
            }
         }
         else
         {
            before = effectiveState == EntityState.Added ? null : property.OriginalValue;
            after = effectiveState == EntityState.Deleted ? null : property.CurrentValue;
         }

         EmitPropertyChange(
            writer,
            jsonPrefix: null,
            clrPrefix: null,
            property.Metadata.Name,
            policy,
            before,
            after,
            subjectId,
            ref changedCount);
      }

      if (hasOwnedReferences)
      {
         VisitOwnedReferenceChanges(
            writer,
            entry,
            effectiveState,
            previousEntry: null,
            policies,
            DefaultOwnedParentPolicy,
            jsonPrefix: null,
            clrPrefix: null,
            deletedOwnedEntries,
            subjectId,
            hasTrackedValueDiff,
            skipUnchangedOnDelete: false,
            depth: 0,
            ref changedCount);
      }

      writer.WriteEndObject();
      writer.WriteNumber("changedCount"u8, changedCount);
      writer.WriteEndObject();
      writer.Flush();

      return changedCount == 0 ? null : buffer.WrittenSpan.ToArray();
   }

   private bool HasTrackedValueDifference(
      EntityEntry entry,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies,
      bool hasOwnedReferences,
      List<EntityEntry>? deletedOwnedEntries)
   {
      foreach (var property in entry.Properties)
      {
         if (!property.IsModified || property.Metadata.IsConcurrencyToken)
         {
            continue;
         }

         if (!ArePropertyValuesEqual(property.OriginalValue, property.CurrentValue))
         {
            return true;
         }
      }

      if (!hasOwnedReferences)
      {
         return false;
      }

      var probeCount = 0;

      VisitOwnedReferenceChanges(
         writer: null,
         entry,
         EntityState.Modified,
         previousEntry: null,
         policies,
         DefaultOwnedParentPolicy,
         jsonPrefix: null,
         clrPrefix: null,
         deletedOwnedEntries,
         subjectId: null,
         hasTrackedValueDiff: true,
         skipUnchangedOnDelete: true,
         depth: 0,
         ref probeCount);

      return probeCount > 0;
   }

   private void EmitPropertyChange(
      Utf8JsonWriter? writer,
      string? jsonPrefix,
      string? clrPrefix,
      string clrName,
      in EfCoreTrackedPropertyPolicy policy,
      object? before,
      object? after,
      string? subjectId,
      ref int changedCount)
   {
      changedCount++;

      if (writer is null)
      {
         return;
      }

      WritePrefixedPropertyName(writer, jsonPrefix, policy.JsonPropertyName);
      writer.WriteStartObject();

      WriteValue(writer, "before"u8, before, clrPrefix, clrName, policy, subjectId);
      WriteValue(writer, "after"u8, after, clrPrefix, clrName, policy, subjectId);

      writer.WriteEndObject();
   }

   private static void WritePrefixedPropertyName(
      Utf8JsonWriter writer,
      string? jsonPrefix,
      string propertyName)
   {
      if (string.IsNullOrEmpty(jsonPrefix))
      {
         writer.WritePropertyName(propertyName);
         return;
      }

      var totalLength = jsonPrefix.Length + 1 + propertyName.Length;

      if (totalLength <= StackPropertyNameThreshold)
      {
         Span<char> buffer = stackalloc char[totalLength];
         jsonPrefix.AsSpan().CopyTo(buffer);
         buffer[jsonPrefix.Length] = '.';
         propertyName.AsSpan().CopyTo(buffer[(jsonPrefix.Length + 1)..]);
         writer.WritePropertyName(buffer);
         return;
      }

      writer.WritePropertyName(string.Concat(jsonPrefix, ".", propertyName));
   }

   private void WriteValue(
      Utf8JsonWriter writer,
      ReadOnlySpan<byte> propertyNameUtf8,
      object? value,
      string? clrPrefix,
      string clrPropertyName,
      in EfCoreTrackedPropertyPolicy policy,
      string? subjectId)
   {
      if (value is null)
      {
         writer.WriteNull(propertyNameUtf8);
         return;
      }

      if (policy.IsPersonalData)
      {
         var text = Convert.ToString(value, CultureInfo.InvariantCulture);
         string? protectedValue;

         if (_protector is not null)
         {
            var fullClrName = CombineSegment(clrPrefix, clrPropertyName);

            try
            {
               protectedValue = _protector.Protect(subjectId, fullClrName, text);
            }
            catch (InvalidOperationException)
            {
               protectedValue = ErasedPlaceholder;
            }
         }
         else
         {
            protectedValue = _redactor is not null
               ? _redactor.Redact(text, AuditRedactionMode.Full, "***")
               : "***";
         }

         writer.WriteString(propertyNameUtf8, protectedValue);
         return;
      }

      if (policy.IsRedacted)
      {
         var text = Convert.ToString(value, CultureInfo.InvariantCulture);
         var redacted = _redactor is not null
            ? _redactor.Redact(text, policy.RedactMode, policy.RedactMask)
            : policy.RedactMask;

         writer.WriteString(propertyNameUtf8, redacted);
         return;
      }

      if (policy.IsHashed)
      {
         var text = Convert.ToString(value, CultureInfo.InvariantCulture);
         var hashed = _redactor is not null
            ? _redactor.Hash(text)
            : ComputeFallbackSha256(text);

         writer.WriteString(propertyNameUtf8, hashed);
         return;
      }

      switch (value)
      {
         case string s:
            writer.WriteString(propertyNameUtf8, s);
            break;
         case bool b:
            writer.WriteBoolean(propertyNameUtf8, b);
            break;
         case int i:
            writer.WriteNumber(propertyNameUtf8, i);
            break;
         case long l:
            writer.WriteNumber(propertyNameUtf8, l);
            break;
         case short sh:
            writer.WriteNumber(propertyNameUtf8, sh);
            break;
         case byte bt:
            writer.WriteNumber(propertyNameUtf8, bt);
            break;
         case double d:
            if (double.IsNaN(d) || double.IsInfinity(d))
            {
               writer.WriteString(propertyNameUtf8, d.ToString(CultureInfo.InvariantCulture));
            }
            else
            {
               writer.WriteNumber(propertyNameUtf8, d);
            }

            break;
         case float f:
            if (float.IsNaN(f) || float.IsInfinity(f))
            {
               writer.WriteString(propertyNameUtf8, f.ToString(CultureInfo.InvariantCulture));
            }
            else
            {
               writer.WriteNumber(propertyNameUtf8, f);
            }

            break;
         case decimal dec:
            writer.WriteNumber(propertyNameUtf8, dec);
            break;
         case byte[] bytes:
            writer.WriteBase64String(propertyNameUtf8, bytes);
            break;
         case Guid g:
            writer.WriteString(propertyNameUtf8, g);
            break;
         case DateTime dt:
            writer.WriteString(propertyNameUtf8, dt);
            break;
         case DateTimeOffset dto:
            writer.WriteString(propertyNameUtf8, dto);
            break;
         default:
            writer.WriteString(propertyNameUtf8, Convert.ToString(value, CultureInfo.InvariantCulture));
            break;
      }
   }

   private static string CombineSegment(string? prefix, string name)
      => string.IsNullOrEmpty(prefix) ? name : string.Concat(prefix, ".", name);
}
