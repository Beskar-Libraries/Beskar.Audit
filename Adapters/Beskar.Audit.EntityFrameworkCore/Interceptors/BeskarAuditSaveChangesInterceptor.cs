using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Internal;
using Beskar.Memory.Owners;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

/// <summary>
/// EF Core <see cref="SaveChangesInterceptor"/> that automatically records property-level create, update, and delete
/// audit entries for tracked entities implementing <see cref="IAuditTrackedEntity"/>, honoring
/// <see cref="AuditIgnoreAttribute"/>, <see cref="AuditRedactAttribute"/>, <see cref="AuditHashAttribute"/>,
/// <see cref="AuditPersonalDataAttribute"/>, and <see cref="AuditPropertyNameAttribute"/>.
/// </summary>
public sealed class BeskarAuditSaveChangesInterceptor : SaveChangesInterceptor
{
   private const int InitialDiffBufferCapacity = 256;
   private const int StackHashThreshold = 256;

   private static readonly ConcurrentDictionary<Type, Dictionary<string, EfCoreTrackedPropertyPolicy>> PolicyCache = new();

   private readonly IAuditRedactor? _redactor;
   private readonly IAuditPersonalDataProtector? _protector;
   private readonly IAuditHasher? _hasher;
   private readonly IAuditContextEnricher[] _enrichers;
   private readonly EfCoreAuditInterceptorOptions _options;
   private readonly AsyncLocal<bool> _inHook = new();

   /// <summary>Creates a save-changes interceptor with optional redaction, crypto-shredding, hashing, and enrichment services.</summary>
   public BeskarAuditSaveChangesInterceptor(
      IAuditRedactor? redactor = null,
      IAuditPersonalDataProtector? protector = null,
      IAuditHasher? hasher = null,
      IEnumerable<IAuditContextEnricher>? enrichers = null,
      EfCoreAuditInterceptorOptions? options = null)
   {
      var resolvedOptions = options ?? new EfCoreAuditInterceptorOptions();

      if (resolvedOptions.EnableTransactionalHashChain && hasher is null)
      {
         throw new InvalidOperationException(
            "EnableTransactionalHashChain requires a non-null IAuditHasher instance.");
      }

      _redactor = redactor;
      _protector = protector;
      _hasher = hasher;
      _enrichers = enrichers is null ? [] : [.. enrichers];
      _options = resolvedOptions;
   }

   /// <inheritdoc />
   public override InterceptionResult<int> SavingChanges(
      DbContextEventData eventData,
      InterceptionResult<int> result)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         _inHook.Value = true;

         try
         {
            CaptureAuditEntriesAsync(eventData.Context, CancellationToken.None)
               .AsTask()
               .GetAwaiter()
               .GetResult();
         }
         finally
         {
            _inHook.Value = false;
         }
      }

      return base.SavingChanges(eventData, result);
   }

   /// <inheritdoc />
   public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
      DbContextEventData eventData,
      InterceptionResult<int> result,
      CancellationToken cancellationToken = default)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         _inHook.Value = true;

         try
         {
            await CaptureAuditEntriesAsync(eventData.Context, cancellationToken).ConfigureAwait(false);
         }
         finally
         {
            _inHook.Value = false;
         }
      }

      return await base.SavingChangesAsync(eventData, result, cancellationToken).ConfigureAwait(false);
   }

   private async ValueTask CaptureAuditEntriesAsync(DbContext db, CancellationToken ct)
   {
      List<EntityEntry>? trackedEntries = null;

      foreach (var entry in db.ChangeTracker.Entries())
      {
         if (entry is { Entity: IAuditTrackedEntity, State: EntityState.Added or EntityState.Modified or EntityState.Deleted })
         {
            trackedEntries ??= [];
            trackedEntries.Add(entry);
         }
      }

      if (trackedEntries is null || trackedEntries.Count == 0)
      {
         return;
      }

      var context = default(AuditContextData);

      for (var i = 0; i < _enrichers.Length; i++)
      {
         _enrichers[i].Enrich(ref context);
      }

      var timeProvider = _options.TimeProvider ?? TimeProvider.System;

      for (var i = 0; i < trackedEntries.Count; i++)
      {
         var entry = trackedEntries[i];
         var tracked = (IAuditTrackedEntity)entry.Entity;
         var clrType = entry.Metadata.ClrType;
         var policies = PolicyCache.GetOrAdd(clrType, BuildPolicies);

         var action = entry.State switch
         {
            EntityState.Added => "created",
            EntityState.Modified => "updated",
            EntityState.Deleted => "deleted",
            _ => "changed"
         };

         var subjectId = tracked.AuditSubjectId ?? tracked.AuditTargetId;
         var payloadUtf8 = BuildEntityDiffPayload(entry, policies, subjectId, out var changedCount);

         if (payloadUtf8 is null || changedCount == 0)
         {
            continue;
         }

         var now = timeProvider.GetUtcNow();
         var entitySlug = clrType.Name.ToLowerInvariant();
         var category = tracked.AuditCategory ?? tracked.AuditScopeType;
         var eventCode = string.Create(CultureInfo.InvariantCulture, $"entity.{entitySlug}.{action}");
         var message = string.Create(
            CultureInfo.InvariantCulture,
            $"{clrType.Name} '{tracked.AuditTargetId}' {action} ({changedCount} field(s))");

         var record = new AuditRecord
         {
            Id = AuditRecordId.NewId(now),
            OccurredAtUtc = now,
            EventCode = eventCode,
            EventVersion = 1,
            Category = category,
            Severity = _options.DefaultSeverity,
            ScopeType = tracked.AuditScopeType,
            ScopeId = tracked.AuditScopeId,
            ActorId = context.ActorId,
            TargetId = tracked.AuditTargetId,
            SubjectId = subjectId,
            Message = message,
            PayloadUtf8 = payloadUtf8,
            TraceId = context.TraceId,
            CorrelationId = context.CorrelationId,
            OperationId = context.OperationId,
            ClientIp = context.ClientIp,
            UserAgent = context.UserAgent
         };

         await EfCoreAuditWriteHelper.StageRecordAsync(
            db,
            record,
            _options.EnableTransactionalHashChain,
            _options.EnableOutbox,
            _hasher,
            ct).ConfigureAwait(false);
      }
   }

   private byte[]? BuildEntityDiffPayload(
      EntityEntry entry,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies,
      string? subjectId,
      out int changedCount)
   {
      var buffer = new ArrayBufferWriter<byte>(InitialDiffBufferCapacity);
      changedCount = 0;

      using var writer = new Utf8JsonWriter(buffer);

      writer.WriteStartObject();
      writer.WritePropertyName("changes"u8);
      writer.WriteStartObject();

      foreach (var property in entry.Properties)
      {
         var clrName = property.Metadata.Name;

         if (!policies.TryGetValue(clrName, out var policy))
         {
            policy = new EfCoreTrackedPropertyPolicy(
               ToCamelCase(clrName),
               Ignore: false,
               IsRedacted: false,
               RedactMode: AuditRedactionMode.Full,
               RedactMask: "***",
               IsHashed: false,
               IsPersonalData: false);
         }

         if (policy.Ignore)
         {
            continue;
         }

         var before = entry.State == EntityState.Added ? null : property.OriginalValue;
         var after = entry.State == EntityState.Deleted ? null : property.CurrentValue;

         if (entry.State == EntityState.Modified && Equals(before, after))
         {
            continue;
         }

         changedCount++;

         writer.WritePropertyName(policy.JsonPropertyName);
         writer.WriteStartObject();

         WriteValue(writer, "before"u8, before, clrName, policy, subjectId);
         WriteValue(writer, "after"u8, after, clrName, policy, subjectId);

         writer.WriteEndObject();
      }

      writer.WriteEndObject();
      writer.WriteNumber("changedCount"u8, changedCount);
      writer.WriteEndObject();
      writer.Flush();

      return changedCount == 0 ? null : buffer.WrittenSpan.ToArray();
   }

   private void WriteValue(
      Utf8JsonWriter writer,
      ReadOnlySpan<byte> propertyNameUtf8,
      object? value,
      string clrPropertyName,
      EfCoreTrackedPropertyPolicy policy,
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

         var protectedValue = _protector is not null
            ? _protector.Protect(subjectId, clrPropertyName, text)
            : _redactor is not null
               ? _redactor.Redact(text, AuditRedactionMode.Full, "***")
               : "***";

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
            writer.WriteNumber(propertyNameUtf8, d);
            break;
         case float f:
            writer.WriteNumber(propertyNameUtf8, f);
            break;
         case decimal dec:
            writer.WriteNumber(propertyNameUtf8, dec);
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

   private static Dictionary<string, EfCoreTrackedPropertyPolicy> BuildPolicies(Type type)
   {
      var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);
      var map = new Dictionary<string, EfCoreTrackedPropertyPolicy>(properties.Length, StringComparer.Ordinal);

      for (var i = 0; i < properties.Length; i++)
      {
         var property = properties[i];
         var ignore = property.GetCustomAttribute<AuditIgnoreAttribute>() is not null;
         var redact = property.GetCustomAttribute<AuditRedactAttribute>();
         var hash = property.GetCustomAttribute<AuditHashAttribute>() is not null;
         var personalData = property.GetCustomAttribute<AuditPersonalDataAttribute>() is not null;
         var explicitName = property.GetCustomAttribute<AuditPropertyNameAttribute>()?.Name;
         var jsonName = string.IsNullOrWhiteSpace(explicitName) ? ToCamelCase(property.Name) : explicitName;

         map[property.Name] = new EfCoreTrackedPropertyPolicy(
            jsonName,
            ignore,
            redact is not null,
            redact?.Mode ?? AuditRedactionMode.Full,
            redact?.Mask ?? "***",
            hash,
            personalData);
      }

      return map;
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
      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];

      SHA256.HashData(owner.Span[..written], digest);

      return Convert.ToHexStringLower(digest);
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
