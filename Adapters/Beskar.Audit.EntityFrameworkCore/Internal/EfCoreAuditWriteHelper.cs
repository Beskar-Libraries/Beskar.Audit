using System.Globalization;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal static class EfCoreAuditWriteHelper
{
   public static async ValueTask<AuditRecord> StageRecordAsync(
      DbContext db,
      AuditRecord record,
      bool enableTransactionalHashChain,
      bool enableOutbox,
      IAuditHasher? hasher,
      CancellationToken ct)
   {
      var staged = await StageRecordWithTrackingAsync(
         db,
         record,
         enableTransactionalHashChain,
         enableOutbox,
         hasher,
         ct).ConfigureAwait(false);

      return staged.Record;
   }

   public static EfCoreStagedAuditItem StageRecordWithTracking(
      DbContext db,
      AuditRecord record,
      bool enableTransactionalHashChain,
      bool enableOutbox,
      IAuditHasher? hasher,
      HashSet<string>? staleHeadScopes = null)
   {
      var effective = record;
      EfCoreScopeHeadSnapshot? headSnapshot = null;

      if (enableTransactionalHashChain && record.Hash.IsEmpty)
      {
         if (hasher is null)
         {
            throw new InvalidOperationException(
               "EnableTransactionalHashChain requires a non-null IAuditHasher instance.");
         }

         var scopeKey = record.ScopeKey.ToString();
         var heads = db.Set<AuditScopeHeadEntity>();
         var head = FindLocalHead(heads, scopeKey);
         var wasAdded = false;

         if (head is not null && staleHeadScopes is not null && staleHeadScopes.Remove(scopeKey))
         {
            var localEntry = db.Entry(head);

            if (localEntry.State != EntityState.Added)
            {
               localEntry.Reload();

               if (localEntry.State == EntityState.Detached)
               {
                  head = null;
               }
            }
         }

         if (head is null)
         {
            head = heads.FirstOrDefault(h => h.ScopeKey == scopeKey);

            if (head is null)
            {
               head = CreateInitialHead(scopeKey, record);
               heads.Add(head);
               wasAdded = true;
            }
         }

         headSnapshot = CaptureHeadSnapshot(db, head, wasAdded);
         effective = StampRecordWithHead(record, head, hasher);

         if (!wasAdded)
         {
            MarkHeadPropertiesModified(db, head);
         }
      }

      var entryEntity = AuditEntryEntity.FromRecord(effective);

      try
      {
         db.Set<AuditEntryEntity>().Add(entryEntity);

         AuditOutboxEntity? outboxEntity = null;

         if (enableOutbox)
         {
            outboxEntity = CreateOutboxEntity(effective);
            db.Set<AuditOutboxEntity>().Add(outboxEntity);
         }

         return new EfCoreStagedAuditItem(effective, entryEntity, outboxEntity, headSnapshot);
      }
      catch
      {
         RollbackPartialStage(db, entryEntity, headSnapshot);
         throw;
      }
   }

   public static async ValueTask<EfCoreStagedAuditItem> StageRecordWithTrackingAsync(
      DbContext db,
      AuditRecord record,
      bool enableTransactionalHashChain,
      bool enableOutbox,
      IAuditHasher? hasher,
      CancellationToken ct,
      HashSet<string>? staleHeadScopes = null)
   {
      var effective = record;
      EfCoreScopeHeadSnapshot? headSnapshot = null;

      if (enableTransactionalHashChain && record.Hash.IsEmpty)
      {
         if (hasher is null)
         {
            throw new InvalidOperationException(
               "EnableTransactionalHashChain requires a non-null IAuditHasher instance.");
         }

         var scopeKey = record.ScopeKey.ToString();
         var heads = db.Set<AuditScopeHeadEntity>();
         var head = FindLocalHead(heads, scopeKey);
         var wasAdded = false;

         if (head is not null && staleHeadScopes is not null && staleHeadScopes.Remove(scopeKey))
         {
            var localEntry = db.Entry(head);

            if (localEntry.State != EntityState.Added)
            {
               await localEntry.ReloadAsync(ct).ConfigureAwait(false);

               if (localEntry.State == EntityState.Detached)
               {
                  head = null;
               }
            }
         }

         if (head is null)
         {
            head = await heads.FirstOrDefaultAsync(h => h.ScopeKey == scopeKey, ct).ConfigureAwait(false);

            if (head is null)
            {
               head = CreateInitialHead(scopeKey, record);
               heads.Add(head);
               wasAdded = true;
            }
         }

         headSnapshot = CaptureHeadSnapshot(db, head, wasAdded);
         effective = StampRecordWithHead(record, head, hasher);

         if (!wasAdded)
         {
            MarkHeadPropertiesModified(db, head);
         }
      }

      var entryEntity = AuditEntryEntity.FromRecord(effective);

      try
      {
         db.Set<AuditEntryEntity>().Add(entryEntity);

         AuditOutboxEntity? outboxEntity = null;

         if (enableOutbox)
         {
            outboxEntity = CreateOutboxEntity(effective);
            db.Set<AuditOutboxEntity>().Add(outboxEntity);
         }

         return new EfCoreStagedAuditItem(effective, entryEntity, outboxEntity, headSnapshot);
      }
      catch
      {
         RollbackPartialStage(db, entryEntity, headSnapshot);
         throw;
      }
   }

   private static void RollbackPartialStage(
      DbContext db,
      AuditEntryEntity entryEntity,
      EfCoreScopeHeadSnapshot? headSnapshot)
   {
      var entry = db.Entry(entryEntity);

      if (entry.State == EntityState.Added)
      {
         entry.State = EntityState.Detached;
      }

      if (headSnapshot is { } snapshot)
      {
         RestoreHeadSnapshot(db, snapshot);
      }
   }

   private static void RestoreHeadSnapshot(DbContext db, EfCoreScopeHeadSnapshot snapshot)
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

   public static void TrackStagedItem(EfCorePendingAuditBatch batch, in EfCoreStagedAuditItem staged)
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

   public static void RollbackBatch(DbContext db, EfCorePendingAuditBatch batch)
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
         RestoreHeadSnapshot(db, snapshot);
      }

      batch.StagedEntries.Clear();
      batch.StagedOutbox.Clear();
      batch.HeadSnapshots.Clear();
      batch.DeferredAdded.Clear();
   }

   private static void MarkHeadPropertiesModified(DbContext db, AuditScopeHeadEntity head)
   {
      var headEntry = db.Entry(head);

      if (headEntry.State == EntityState.Added)
      {
         return;
      }

      headEntry.Property(static h => h.LastSequence).IsModified = true;
      headEntry.Property(static h => h.LastHash).IsModified = true;
      headEntry.Property(static h => h.UpdatedAtUtcTicks).IsModified = true;
      headEntry.Property(static h => h.Version).IsModified = true;
   }

   public static AuditRecord StampRecordWithHead(
      AuditRecord record,
      AuditScopeHeadEntity head,
      IAuditHasher hasher)
   {
      var nextSequence = new AuditSequenceNumber(head.LastSequence + 1);
      var previousHash = AuditHash.TryParse(head.LastHash, CultureInfo.InvariantCulture, out var parsedPrevious)
         ? parsedPrevious
         : AuditHash.Genesis;

      var hash = hasher.ComputeRecordHash(record, nextSequence, previousHash);

      head.LastSequence = nextSequence.Value;
      head.LastHash = hash.Value;
      head.UpdatedAtUtcTicks = record.OccurredAtUtc.UtcTicks;
      head.Version++;

      return record.WithChainStamp(nextSequence, previousHash, hash);
   }

   public static AuditOutboxEntity CreateOutboxEntity(AuditRecord record)
   {
      var payloadLineJson = EfCoreOutboxJsonCodec.SerializeToJson(record);
      var occurredTicks = record.OccurredAtUtc.UtcTicks;

      return new AuditOutboxEntity
      {
         Id = Guid.CreateVersion7(record.OccurredAtUtc),
         AuditEntryId = record.Id.Value,
         PayloadLineJson = payloadLineJson,
         CreatedAtUtcTicks = occurredTicks,
         NextAttemptAtUtcTicks = occurredTicks,
         AttemptCount = 0,
         DeadLettered = false
      };
   }

   private static AuditScopeHeadEntity CreateInitialHead(string scopeKey, AuditRecord record)
   {
      var normalizedScope = record.ScopeKey;

      return new AuditScopeHeadEntity
      {
         ScopeKey = scopeKey,
         ScopeType = normalizedScope.ScopeType,
         ScopeId = normalizedScope.ScopeId,
         LastSequence = 0,
         LastHash = AuditHash.Genesis.Value,
         UpdatedAtUtcTicks = record.OccurredAtUtc.UtcTicks,
         Version = 0
      };
   }

   private static EfCoreScopeHeadSnapshot CaptureHeadSnapshot(DbContext db, AuditScopeHeadEntity head, bool wasAdded)
   {
      var state = wasAdded ? EntityState.Added : db.Entry(head).State;

      return new EfCoreScopeHeadSnapshot(
         head,
         wasAdded,
         head.LastSequence,
         head.LastHash,
         head.UpdatedAtUtcTicks,
         head.Version,
         state);
   }

   private static AuditScopeHeadEntity? FindLocalHead(DbSet<AuditScopeHeadEntity> heads, string scopeKey)
   {
      foreach (var tracked in heads.Local)
      {
         if (string.Equals(tracked.ScopeKey, scopeKey, StringComparison.Ordinal))
         {
            return tracked;
         }
      }

      return null;
   }
}
