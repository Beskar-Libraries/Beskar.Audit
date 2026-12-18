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
      IAuditHasher? hasher)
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
      }

      var entryEntity = AuditEntryEntity.FromRecord(effective);
      db.Set<AuditEntryEntity>().Add(entryEntity);

      AuditOutboxEntity? outboxEntity = null;

      if (enableOutbox)
      {
         outboxEntity = CreateOutboxEntity(effective);
         db.Set<AuditOutboxEntity>().Add(outboxEntity);
      }

      return new EfCoreStagedAuditItem(effective, entryEntity, outboxEntity, headSnapshot);
   }

   public static async ValueTask<EfCoreStagedAuditItem> StageRecordWithTrackingAsync(
      DbContext db,
      AuditRecord record,
      bool enableTransactionalHashChain,
      bool enableOutbox,
      IAuditHasher? hasher,
      CancellationToken ct)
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
      }

      var entryEntity = AuditEntryEntity.FromRecord(effective);
      db.Set<AuditEntryEntity>().Add(entryEntity);

      AuditOutboxEntity? outboxEntity = null;

      if (enableOutbox)
      {
         outboxEntity = CreateOutboxEntity(effective);
         db.Set<AuditOutboxEntity>().Add(outboxEntity);
      }

      return new EfCoreStagedAuditItem(effective, entryEntity, outboxEntity, headSnapshot);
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
      return new AuditScopeHeadEntity
      {
         ScopeKey = scopeKey,
         ScopeType = record.ScopeType,
         ScopeId = record.ScopeId,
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
