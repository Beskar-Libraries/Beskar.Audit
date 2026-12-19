using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Internal;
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
public sealed partial class BeskarAuditSaveChangesInterceptor : SaveChangesInterceptor
{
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

   /// <inheritdoc />
   public override InterceptionResult ThrowingConcurrencyException(
      ConcurrencyExceptionEventData eventData,
      InterceptionResult result)
   {
      if (eventData.Context is not null && !_inHook.Value && !result.IsSuppressed)
      {
         RollbackPendingBatch(eventData.Context);
      }

      return base.ThrowingConcurrencyException(eventData, result);
   }

   /// <inheritdoc />
   public override ValueTask<InterceptionResult> ThrowingConcurrencyExceptionAsync(
      ConcurrencyExceptionEventData eventData,
      InterceptionResult result,
      CancellationToken cancellationToken = default)
   {
      if (eventData.Context is not null && !_inHook.Value && !result.IsSuppressed)
      {
         RollbackPendingBatch(eventData.Context);
      }

      return base.ThrowingConcurrencyExceptionAsync(eventData, result, cancellationToken);
   }

   private void CaptureAuditEntries(DbContext db)
   {
      _pendingBatches.Remove(db);

      var trackedEntries = CollectTrackedEntries(db, out var deletedOwnedEntries);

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
            var trackedEntry = trackedEntries[i];
            var entry = trackedEntry.Entry;
            var effectiveState = trackedEntry.EffectiveState;
            var tracked = (IAuditTrackedEntity)entry.Entity;
            var clrType = entry.Metadata.ClrType;
            var policies = PolicyCache.GetOrAdd(clrType, BuildPolicies);
            var now = timeProvider.GetUtcNow();

            if (effectiveState == EntityState.Added && HasDatabaseGeneratedPrimaryKey(entry))
            {
               batch.DeferredAdded.Add(new EfCoreDeferredTrackedEntity(entry, tracked, clrType, policies, context, now));
               continue;
            }

            var record = TryBuildAuditRecord(
               entry,
               effectiveState,
               tracked,
               clrType,
               policies,
               deletedOwnedEntries,
               context,
               now);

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

      var trackedEntries = CollectTrackedEntries(db, out var deletedOwnedEntries);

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
            var trackedEntry = trackedEntries[i];
            var entry = trackedEntry.Entry;
            var effectiveState = trackedEntry.EffectiveState;
            var tracked = (IAuditTrackedEntity)entry.Entity;
            var clrType = entry.Metadata.ClrType;
            var policies = PolicyCache.GetOrAdd(clrType, BuildPolicies);
            var now = timeProvider.GetUtcNow();

            if (effectiveState == EntityState.Added && HasDatabaseGeneratedPrimaryKey(entry))
            {
               batch.DeferredAdded.Add(new EfCoreDeferredTrackedEntity(entry, tracked, clrType, policies, context, now));
               continue;
            }

            var record = TryBuildAuditRecord(
               entry,
               effectiveState,
               tracked,
               clrType,
               policies,
               deletedOwnedEntries,
               context,
               now);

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
               deletedOwnedEntries: null,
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
               deletedOwnedEntries: null,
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

   private static List<EfCoreTrackedEntityChange>? CollectTrackedEntries(
      DbContext db,
      out List<EntityEntry>? deletedOwnedEntries)
   {
      List<EfCoreTrackedEntityChange>? trackedEntries = null;
      List<EntityEntry>? unchangedOwners = null;
      var hasChangedOwnedEntries = false;
      deletedOwnedEntries = null;

      foreach (var entry in db.ChangeTracker.Entries())
      {
         var state = entry.State;

         if (entry.Metadata.IsOwned() && state is EntityState.Added or EntityState.Modified or EntityState.Deleted)
         {
            hasChangedOwnedEntries = true;

            if (state == EntityState.Deleted)
            {
               deletedOwnedEntries ??= [];
               deletedOwnedEntries.Add(entry);
            }
         }

         if (entry.Entity is not IAuditTrackedEntity)
         {
            continue;
         }

         if (state is EntityState.Added or EntityState.Modified or EntityState.Deleted)
         {
            trackedEntries ??= [];
            trackedEntries.Add(new EfCoreTrackedEntityChange(entry, state));
         }
         else if (state == EntityState.Unchanged && HasOwnedReferenceNavigations(entry.Metadata))
         {
            unchangedOwners ??= [];
            unchangedOwners.Add(entry);
         }
      }

      if (hasChangedOwnedEntries && unchangedOwners is not null)
      {
         for (var i = 0; i < unchangedOwners.Count; i++)
         {
            var owner = unchangedOwners[i];

            if (HasChangedOwnedDescendant(owner, deletedOwnedEntries, depth: 0))
            {
               trackedEntries ??= [];
               trackedEntries.Add(new EfCoreTrackedEntityChange(owner, EntityState.Modified));
            }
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
      List<EntityEntry>? deletedOwnedEntries,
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
      var payloadUtf8 = BuildEntityDiffPayload(
         entry,
         effectiveState,
         policies,
         deletedOwnedEntries,
         subjectId,
         out var changedCount);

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
}
