using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Memory.Owners;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

public sealed partial class BeskarAuditSaveChangesInterceptor
{
   private const int StackHashThreshold = 256;

   private static readonly EfCoreTrackedPropertyPolicy DefaultOwnedParentPolicy = new(
      string.Empty,
      Ignore: false,
      IsRedacted: false,
      RedactMode: AuditRedactionMode.Full,
      RedactMask: "***",
      IsHashed: false,
      IsPersonalData: false);

   private static readonly ConcurrentDictionary<Type, Dictionary<string, EfCoreTrackedPropertyPolicy>> PolicyCache = new();

   private static bool HasDatabaseGeneratedPrimaryKey(EntityEntry entry)
   {
      var primaryKey = entry.Metadata.FindPrimaryKey();

      if (primaryKey is null)
      {
         return false;
      }

      for (var i = 0; i < primaryKey.Properties.Count; i++)
      {
         var keyProperty = primaryKey.Properties[i];
         var propertyEntry = entry.Property(keyProperty.Name);

         if (propertyEntry.IsTemporary)
         {
            return true;
         }

         if (keyProperty.ValueGenerated.HasFlag(ValueGenerated.OnAdd)
            && IsUnassignedKeyValue(propertyEntry.CurrentValue))
         {
            return true;
         }
      }

      return false;
   }

   private static bool IsUnassignedKeyValue(object? value)
   {
      return value switch
      {
         null => true,
         int i => i == 0,
         long l => l == 0L,
         short s => s == 0,
         byte b => b == 0,
         Guid g => g == Guid.Empty,
         _ => false
      };
   }

   private static bool ShouldOmitProperty(in EfCoreTrackedPropertyPolicy policy)
      => policy.Ignore || (policy.IsRedacted && policy.RedactMode == AuditRedactionMode.Remove);

   private static bool ArePropertyValuesEqual(object? before, object? after)
   {
      if (ReferenceEquals(before, after))
      {
         return true;
      }

      if (before is byte[] leftBytes && after is byte[] rightBytes)
      {
         return leftBytes.AsSpan().SequenceEqual(rightBytes);
      }

      return Equals(before, after);
   }

   private static EfCoreTrackedPropertyPolicy CombineOwnedPropertyPolicy(
      in EfCoreTrackedPropertyPolicy parentPolicy,
      in EfCoreTrackedPropertyPolicy childPolicy)
   {
      var ignore = parentPolicy.Ignore || childPolicy.Ignore;
      var isPersonalData = parentPolicy.IsPersonalData || childPolicy.IsPersonalData;
      var isRedacted = childPolicy.IsRedacted || parentPolicy.IsRedacted;
      var redactMode = childPolicy.IsRedacted
         ? childPolicy.RedactMode
         : parentPolicy.IsRedacted
            ? parentPolicy.RedactMode
            : AuditRedactionMode.Full;
      var redactMask = childPolicy.IsRedacted
         ? childPolicy.RedactMask
         : parentPolicy.IsRedacted
            ? parentPolicy.RedactMask
            : "***";
      var isHashed = parentPolicy.IsHashed || childPolicy.IsHashed;

      return new EfCoreTrackedPropertyPolicy(
         childPolicy.JsonPropertyName,
         ignore,
         isRedacted,
         redactMode,
         redactMask,
         isHashed,
         isPersonalData);
   }

   private static EfCoreTrackedPropertyPolicy ResolveMemberPolicy(
      IPropertyBase metadata,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies)
   {
      var clrName = metadata.Name;

      if (policies.TryGetValue(clrName, out var policy))
      {
         return policy;
      }

      if (metadata.PropertyInfo is { } propertyInfo)
      {
         return CreatePolicyFromProperty(propertyInfo);
      }

      return new EfCoreTrackedPropertyPolicy(
         ToCamelCase(clrName),
         Ignore: false,
         IsRedacted: false,
         RedactMode: AuditRedactionMode.Full,
         RedactMask: "***",
         IsHashed: false,
         IsPersonalData: false);
   }

   private static Dictionary<string, EfCoreTrackedPropertyPolicy> BuildPolicies(Type type)
   {
      var map = new Dictionary<string, EfCoreTrackedPropertyPolicy>(StringComparer.Ordinal);

      for (var current = type; current is not null && current != typeof(object); current = current.BaseType)
      {
         var properties = current.GetProperties(
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.DeclaredOnly);

         for (var i = 0; i < properties.Length; i++)
         {
            var property = properties[i];

            if (map.ContainsKey(property.Name))
            {
               continue;
            }

            map[property.Name] = CreatePolicyFromProperty(property);
         }
      }

      return map;
   }

   private static EfCoreTrackedPropertyPolicy CreatePolicyFromProperty(PropertyInfo property)
   {
      var ignore = property.GetCustomAttribute<AuditIgnoreAttribute>() is not null;
      var redact = property.GetCustomAttribute<AuditRedactAttribute>();
      var hash = property.GetCustomAttribute<AuditHashAttribute>() is not null;
      var personalData = property.GetCustomAttribute<AuditPersonalDataAttribute>() is not null;
      var explicitName = property.GetCustomAttribute<AuditPropertyNameAttribute>()?.Name;
      var jsonName = string.IsNullOrWhiteSpace(explicitName) ? ToCamelCase(property.Name) : explicitName;

      return new EfCoreTrackedPropertyPolicy(
         jsonName,
         ignore,
         redact is not null,
         redact?.Mode ?? AuditRedactionMode.Full,
         redact?.Mask ?? "***",
         hash,
         personalData);
   }

   private static string? ComputeFallbackSha256(string? value)
   {
      if (value is null)
      {
         return null;
      }

      var byteCount = Encoding.UTF8.GetByteCount(value);
      Span<byte> stackBuffer = stackalloc byte[StackHashThreshold];

      using var owner = byteCount <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      var written = Encoding.UTF8.GetBytes(value.AsSpan(), owner.Span);

      try
      {
         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         SHA256.HashData(owner.Span[..written], digest);

         return string.Concat("sha256:", Convert.ToHexStringLower(digest));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(owner.Span[..written]);
      }
   }

   private static string ToCamelCase(string name)
   {
      if (string.IsNullOrEmpty(name) || char.IsLower(name[0]))
      {
         return name;
      }

      return string.Create(name.Length, name, static (destination, source) =>
      {
         source.AsSpan().CopyTo(destination);
         destination[0] = char.ToLowerInvariant(source[0]);
      });
   }
}
