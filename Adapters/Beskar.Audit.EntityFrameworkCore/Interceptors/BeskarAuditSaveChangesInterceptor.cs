using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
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
using Microsoft.EntityFrameworkCore.Metadata;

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

   private const string ErasedPlaceholder = "[ERASED]";

   private static readonly ConcurrentDictionary<Type, Dictionary<string, EfCoreTrackedPropertyPolicy>> PolicyCache = new();

   private readonly IAuditRedactor? _redactor;
   private readonly IAuditPersonalDataProtector? _protector;
   private readonly IAuditHasher? _hasher;
   private readonly IAuditContextEnricher[] _enrichers;
   private readonly EfCoreAuditInterceptorOptions _options;
   private readonly AsyncLocal<bool> _inHook = new();

   private readonly ConditionalWeakTable<DbContext, EfCorePendingAuditBatch> _pendingBatches = new();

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
            CaptureAuditEntries(eventData.Context);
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

   /// <inheritdoc />
   public override int SavedChanges(SaveChangesCompletedEventData eventData, int result)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         var batch = TakePendingBatch(eventData.Context);

         if (batch is { DeferredAdded.Count: > 0 })
         {
            _inHook.Value = true;

            try
            {
               FlushDeferredEntries(eventData.Context, batch.DeferredAdded);
            }
            finally
            {
               _inHook.Value = false;
            }
         }
      }

      return base.SavedChanges(eventData, result);
   }

   /// <inheritdoc />
   public override async ValueTask<int> SavedChangesAsync(
      SaveChangesCompletedEventData eventData,
      int result,
      CancellationToken cancellationToken = default)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         var batch = TakePendingBatch(eventData.Context);

         if (batch is { DeferredAdded.Count: > 0 })
         {
            _inHook.Value = true;

            try
            {
               await FlushDeferredEntriesAsync(eventData.Context, batch.DeferredAdded, cancellationToken)
                  .ConfigureAwait(false);
            }
            finally
            {
               _inHook.Value = false;
            }
         }
      }

      return await base.SavedChangesAsync(eventData, result, cancellationToken).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public override void SaveChangesFailed(DbContextErrorEventData eventData)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         RollbackPendingBatch(eventData.Context);
      }

      base.SaveChangesFailed(eventData);
   }

   /// <inheritdoc />
   public override Task SaveChangesFailedAsync(
      DbContextErrorEventData eventData,
      CancellationToken cancellationToken = default)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         RollbackPendingBatch(eventData.Context);
      }

      return base.SaveChangesFailedAsync(eventData, cancellationToken);
   }

   /// <inheritdoc />
   public override void SaveChangesCanceled(DbContextEventData eventData)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         RollbackPendingBatch(eventData.Context);
      }

      base.SaveChangesCanceled(eventData);
   }

   /// <inheritdoc />
   public override Task SaveChangesCanceledAsync(
      DbContextEventData eventData,
      CancellationToken cancellationToken = default)
   {
      if (eventData.Context is not null && !_inHook.Value)
      {
         RollbackPendingBatch(eventData.Context);
      }

      return base.SaveChangesCanceledAsync(eventData, cancellationToken);
   }

   private void CaptureAuditEntries(DbContext db)
   {
      _pendingBatches.Remove(db);

      var trackedEntries = CollectTrackedEntries(db);

      if (trackedEntries is null || trackedEntries.Count == 0)
      {
         return;
      }

      var context = BuildEnrichedContext();
      var timeProvider = _options.TimeProvider ?? TimeProvider.System;
      var batch = new EfCorePendingAuditBatch();

      try
      {
         for (var i = 0; i < trackedEntries.Count; i++)
         {
            var entry = trackedEntries[i];
            var tracked = (IAuditTrackedEntity)entry.Entity;
            var clrType = entry.Metadata.ClrType;
            var policies = PolicyCache.GetOrAdd(clrType, BuildPolicies);
            var now = timeProvider.GetUtcNow();

            if (entry.State == EntityState.Added && HasDatabaseGeneratedPrimaryKey(entry))
            {
               batch.DeferredAdded.Add(new EfCoreDeferredTrackedEntity(entry, tracked, clrType, policies, context, now));
               continue;
            }

            var record = TryBuildAuditRecord(entry, entry.State, tracked, clrType, policies, context, now);

            if (record is null)
            {
               continue;
            }

            var staged = EfCoreAuditWriteHelper.StageRecordWithTracking(
               db,
               record,
               _options.EnableTransactionalHashChain,
               _options.EnableOutbox,
               _hasher);

            TrackStagedItem(batch, staged);
         }
      }
      catch
      {
         RollbackBatch(db, batch);
         throw;
      }

      if (batch.StagedEntries.Count > 0 || batch.DeferredAdded.Count > 0)
      {
         _pendingBatches.AddOrUpdate(db, batch);
      }
   }

   private async ValueTask CaptureAuditEntriesAsync(DbContext db, CancellationToken ct)
   {
      _pendingBatches.Remove(db);

      var trackedEntries = CollectTrackedEntries(db);

      if (trackedEntries is null || trackedEntries.Count == 0)
      {
         return;
      }

      var context = BuildEnrichedContext();
      var timeProvider = _options.TimeProvider ?? TimeProvider.System;
      var batch = new EfCorePendingAuditBatch();

      try
      {
         for (var i = 0; i < trackedEntries.Count; i++)
         {
            var entry = trackedEntries[i];
            var tracked = (IAuditTrackedEntity)entry.Entity;
            var clrType = entry.Metadata.ClrType;
            var policies = PolicyCache.GetOrAdd(clrType, BuildPolicies);
            var now = timeProvider.GetUtcNow();

            if (entry.State == EntityState.Added && HasDatabaseGeneratedPrimaryKey(entry))
            {
               batch.DeferredAdded.Add(new EfCoreDeferredTrackedEntity(entry, tracked, clrType, policies, context, now));
               continue;
            }

            var record = TryBuildAuditRecord(entry, entry.State, tracked, clrType, policies, context, now);

            if (record is null)
            {
               continue;
            }

            var staged = await EfCoreAuditWriteHelper.StageRecordWithTrackingAsync(
               db,
               record,
               _options.EnableTransactionalHashChain,
               _options.EnableOutbox,
               _hasher,
               ct).ConfigureAwait(false);

            TrackStagedItem(batch, staged);
         }
      }
      catch
      {
         RollbackBatch(db, batch);
         throw;
      }

      if (batch.StagedEntries.Count > 0 || batch.DeferredAdded.Count > 0)
      {
         _pendingBatches.AddOrUpdate(db, batch);
      }
   }

   private void FlushDeferredEntries(DbContext db, List<EfCoreDeferredTrackedEntity> deferredEntries)
   {
      var deferredBatch = new EfCorePendingAuditBatch();

      try
      {
         for (var i = 0; i < deferredEntries.Count; i++)
         {
            var deferred = deferredEntries[i];
            var record = TryBuildAuditRecord(
               deferred.Entry,
               EntityState.Added,
               deferred.Tracked,
               deferred.ClrType,
               deferred.Policies,
               deferred.Context,
               deferred.OccurredAtUtc);

            if (record is null)
            {
               continue;
            }

            var staged = EfCoreAuditWriteHelper.StageRecordWithTracking(
               db,
               record,
               _options.EnableTransactionalHashChain,
               _options.EnableOutbox,
               _hasher);

            TrackStagedItem(deferredBatch, staged);
         }

         if (deferredBatch.StagedEntries.Count > 0)
         {
            db.SaveChanges();
         }
      }
      catch
      {
         RollbackBatch(db, deferredBatch);
         throw;
      }
   }

   private async ValueTask FlushDeferredEntriesAsync(
      DbContext db,
      List<EfCoreDeferredTrackedEntity> deferredEntries,
      CancellationToken ct)
   {
      var deferredBatch = new EfCorePendingAuditBatch();

      try
      {
         for (var i = 0; i < deferredEntries.Count; i++)
         {
            var deferred = deferredEntries[i];
            var record = TryBuildAuditRecord(
               deferred.Entry,
               EntityState.Added,
               deferred.Tracked,
               deferred.ClrType,
               deferred.Policies,
               deferred.Context,
               deferred.OccurredAtUtc);

            if (record is null)
            {
               continue;
            }

            var staged = await EfCoreAuditWriteHelper.StageRecordWithTrackingAsync(
               db,
               record,
               _options.EnableTransactionalHashChain,
               _options.EnableOutbox,
               _hasher,
               ct).ConfigureAwait(false);

            TrackStagedItem(deferredBatch, staged);
         }

         if (deferredBatch.StagedEntries.Count > 0)
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
         }
      }
      catch
      {
         RollbackBatch(db, deferredBatch);
         throw;
      }
   }

   private EfCorePendingAuditBatch? TakePendingBatch(DbContext db)
   {
      if (!_pendingBatches.TryGetValue(db, out var batch))
      {
         return null;
      }

      _pendingBatches.Remove(db);
      return batch;
   }

   private void RollbackPendingBatch(DbContext db)
   {
      var batch = TakePendingBatch(db);

      if (batch is not null)
      {
         RollbackBatch(db, batch);
      }
   }

   private static void TrackStagedItem(EfCorePendingAuditBatch batch, in EfCoreStagedAuditItem staged)
   {
      batch.StagedEntries.Add(staged.Entry);

      if (staged.Outbox is not null)
      {
         batch.StagedOutbox.Add(staged.Outbox);
      }

      if (staged.HeadSnapshot is { } headSnapshot)
      {
         batch.HeadSnapshots.TryAdd(headSnapshot.Head.ScopeKey, headSnapshot);
      }
   }

   private static void RollbackBatch(DbContext db, EfCorePendingAuditBatch batch)
   {
      for (var i = 0; i < batch.StagedEntries.Count; i++)
      {
         db.Entry(batch.StagedEntries[i]).State = EntityState.Detached;
      }

      for (var i = 0; i < batch.StagedOutbox.Count; i++)
      {
         db.Entry(batch.StagedOutbox[i]).State = EntityState.Detached;
      }

      foreach (var snapshot in batch.HeadSnapshots.Values)
      {
         var headEntry = db.Entry(snapshot.Head);

         if (snapshot.WasAdded)
         {
            headEntry.State = EntityState.Detached;
         }
         else
         {
            snapshot.Head.LastSequence = snapshot.OriginalLastSequence;
            snapshot.Head.LastHash = snapshot.OriginalLastHash;
            snapshot.Head.UpdatedAtUtcTicks = snapshot.OriginalUpdatedAtUtcTicks;
            snapshot.Head.Version = snapshot.OriginalVersion;
            headEntry.State = snapshot.OriginalState;
         }
      }

      batch.StagedEntries.Clear();
      batch.StagedOutbox.Clear();
      batch.HeadSnapshots.Clear();
      batch.DeferredAdded.Clear();
   }

   private AuditContextData BuildEnrichedContext()
   {
      var context = default(AuditContextData);

      for (var i = 0; i < _enrichers.Length; i++)
      {
         _enrichers[i].Enrich(ref context);
      }

      return context;
   }

   private static List<EntityEntry>? CollectTrackedEntries(DbContext db)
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

      return trackedEntries;
   }

   private AuditRecord? TryBuildAuditRecord(
      EntityEntry entry,
      EntityState effectiveState,
      IAuditTrackedEntity tracked,
      Type clrType,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies,
      in AuditContextData context,
      DateTimeOffset now)
   {
      var action = effectiveState switch
      {
         EntityState.Added => "created",
         EntityState.Modified => "updated",
         EntityState.Deleted => "deleted",
         _ => "changed"
      };

      var subjectId = tracked.AuditSubjectId ?? tracked.AuditTargetId;
      var payloadUtf8 = BuildEntityDiffPayload(entry, effectiveState, policies, subjectId, out var changedCount);

      if (payloadUtf8 is null || changedCount == 0)
      {
         return null;
      }

      var entitySlug = clrType.Name.ToLowerInvariant();
      var category = tracked.AuditCategory ?? tracked.AuditScopeType;
      var eventCode = string.Create(CultureInfo.InvariantCulture, $"entity.{entitySlug}.{action}");
      var message = string.Create(
         CultureInfo.InvariantCulture,
         $"{clrType.Name} '{tracked.AuditTargetId}' {action} ({changedCount} field(s))");

      return new AuditRecord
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
   }

   private byte[]? BuildEntityDiffPayload(
      EntityEntry entry,
      EntityState effectiveState,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies,
      string? subjectId,
      out int changedCount)
   {
      var isModified = effectiveState == EntityState.Modified;
      var hasTrackedValueDiff = false;

      if (isModified)
      {
         foreach (var property in entry.Properties)
         {
            if (!property.IsModified)
            {
               continue;
            }

            var policy = ResolvePropertyPolicy(property, policies);

            if (ShouldOmitProperty(policy))
            {
               continue;
            }

            if (!ArePropertyValuesEqual(property.OriginalValue, property.CurrentValue))
            {
               hasTrackedValueDiff = true;
               break;
            }
         }
      }

      var buffer = new ArrayBufferWriter<byte>(InitialDiffBufferCapacity);
      changedCount = 0;

      using var writer = new Utf8JsonWriter(buffer);

      writer.WriteStartObject();
      writer.WritePropertyName("changes"u8);
      writer.WriteStartObject();

      foreach (var property in entry.Properties)
      {
         var clrName = property.Metadata.Name;
         var policy = ResolvePropertyPolicy(property, policies);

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

               before = null;
               after = property.CurrentValue;
            }
         }
         else
         {
            before = effectiveState == EntityState.Added ? null : property.OriginalValue;
            after = effectiveState == EntityState.Deleted ? null : property.CurrentValue;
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
         string? protectedValue;

         if (_protector is not null)
         {
            try
            {
               protectedValue = _protector.Protect(subjectId, clrPropertyName, text);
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

   private static EfCoreTrackedPropertyPolicy ResolvePropertyPolicy(
      PropertyEntry property,
      Dictionary<string, EfCoreTrackedPropertyPolicy> policies)
   {
      var clrName = property.Metadata.Name;

      if (policies.TryGetValue(clrName, out var policy))
      {
         return policy;
      }

      if (property.Metadata.PropertyInfo is { } propertyInfo)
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
