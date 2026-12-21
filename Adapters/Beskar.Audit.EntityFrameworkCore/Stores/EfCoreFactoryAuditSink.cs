using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Bulk;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Internal;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Stores;

/// <summary>
/// Multi-pod-safe batched EF Core <see cref="IAuditSink"/> backed by <see cref="IDbContextFactory{TContext}"/>.
/// Disables auto-detect-changes for high-throughput batches, supports pluggable bulk inserters,
/// and retries transient optimistic concurrency conflicts on <see cref="AuditScopeHeadEntity"/>.
/// </summary>
public sealed class EfCoreFactoryAuditSink<TContext> : IAuditSink
   where TContext : DbContext
{
   private readonly IDbContextFactory<TContext> _factory;
   private readonly EfCoreAuditSinkOptions _options;
   private readonly IAuditHasher? _hasher;
   private readonly TimeProvider _timeProvider;

   /// <summary>Creates a factory-backed sink with optional bulk insertion, transactional hashing, and clock injection.</summary>
   public EfCoreFactoryAuditSink(
      IDbContextFactory<TContext> dbFactory,
      EfCoreAuditSinkOptions? options = null,
      IAuditHasher? hasher = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(dbFactory);

      var resolvedOptions = options ?? new EfCoreAuditSinkOptions { AutoSaveChanges = true };

      if (resolvedOptions.EnableTransactionalHashChain && hasher is null)
      {
         throw new InvalidOperationException(
            "EnableTransactionalHashChain requires a non-null IAuditHasher instance.");
      }

      _factory = dbFactory;
      _options = resolvedOptions;
      _hasher = hasher;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      return WriteBatchAsync([record], ct);
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      var bulkInserter = _options.BulkInserter
         ?? (_options.UseBulkInsert ? ParameterizedSqlBulkInserter.Instance : null);

      var maxAttempts = Math.Max(1, _options.MaxConcurrencyRetries);

      for (var attempt = 1; ; attempt++)
      {
         await using var db = await _factory.CreateDbContextAsync(ct).ConfigureAwait(false);
         db.ChangeTracker.AutoDetectChangesEnabled = false;

         try
         {
            if (bulkInserter is not null && db.Database.IsRelational())
            {
               var strategy = db.Database.CreateExecutionStrategy();

               await strategy.ExecuteAsync(async () =>
               {
                  db.ChangeTracker.Clear();

                  await using var transaction = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

                  var (entries, outboxRows, hasHeadChanges) = await PrepareBatchAsync(db, records, ct).ConfigureAwait(false);

                  if (hasHeadChanges)
                  {
                     await db.SaveChangesAsync(ct).ConfigureAwait(false);
                  }

                  await bulkInserter.BulkInsertAsync(db, entries, outboxRows, ct).ConfigureAwait(false);
                  await transaction.CommitAsync(ct).ConfigureAwait(false);
               }).ConfigureAwait(false);
            }
            else
            {
               var (entries, outboxRows, _) = await PrepareBatchAsync(db, records, ct).ConfigureAwait(false);

               db.Set<AuditEntryEntity>().AddRange(entries);

               if (outboxRows is { Count: > 0 })
               {
                  db.Set<AuditOutboxEntity>().AddRange(outboxRows);
               }

               await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }

            return;
         }
         catch (Exception ex) when (attempt < maxAttempts && IsTransientConcurrencyOrLock(ex))
         {
            var delay = TimeSpan.FromMilliseconds(Math.Min(250, 15 * attempt));
            await Task.Delay(delay, _timeProvider, ct).ConfigureAwait(false);
         }
      }
   }

   private async ValueTask<(List<AuditEntryEntity> Entries, List<AuditOutboxEntity>? OutboxRows, bool HasHeadChanges)> PrepareBatchAsync(
      TContext db,
      IReadOnlyList<AuditRecord> records,
      CancellationToken ct)
   {
      var count = records.Count;
      var entries = new List<AuditEntryEntity>(count);
      var outboxRows = _options.EnableOutbox ? new List<AuditOutboxEntity>(count) : null;

      Dictionary<string, AuditScopeHeadEntity>? headMap = null;
      HashSet<string>? existingHeadKeys = null;
      List<AuditScopeHeadEntity>? newHeads = null;

      if (_options.EnableTransactionalHashChain)
      {
         var neededKeys = new HashSet<string>(StringComparer.Ordinal);

         for (var i = 0; i < count; i++)
         {
            if (records[i].Hash.IsEmpty)
            {
               neededKeys.Add(records[i].ScopeKey.ToString());
            }
         }

         if (neededKeys.Count > 0)
         {
            var keyArray = new string[neededKeys.Count];
            neededKeys.CopyTo(keyArray);

            var loadedHeads = await db.Set<AuditScopeHeadEntity>()
               .Where(h => keyArray.Contains(h.ScopeKey))
               .ToListAsync(ct)
               .ConfigureAwait(false);

            headMap = new Dictionary<string, AuditScopeHeadEntity>(neededKeys.Count, StringComparer.Ordinal);
            existingHeadKeys = new HashSet<string>(loadedHeads.Count, StringComparer.Ordinal);

            for (var i = 0; i < loadedHeads.Count; i++)
            {
               var loaded = loadedHeads[i];
               headMap[loaded.ScopeKey] = loaded;
               existingHeadKeys.Add(loaded.ScopeKey);
            }
         }
      }

      for (var i = 0; i < count; i++)
      {
         var effective = records[i];

         if (headMap is not null && effective.Hash.IsEmpty)
         {
            var scopeKey = effective.ScopeKey.ToString();

            if (!headMap.TryGetValue(scopeKey, out var head))
            {
               var normalizedScope = effective.ScopeKey;

               head = new AuditScopeHeadEntity
               {
                  ScopeKey = scopeKey,
                  ScopeType = normalizedScope.ScopeType,
                  ScopeId = normalizedScope.ScopeId,
                  LastSequence = 0,
                  LastHash = AuditHash.Genesis.Value,
                  UpdatedAtUtcTicks = effective.OccurredAtUtc.UtcTicks,
                  Version = 0
               };

               headMap[scopeKey] = head;
               newHeads ??= [];
               newHeads.Add(head);
            }

            effective = EfCoreAuditWriteHelper.StampRecordWithHead(effective, head, _hasher!);
         }

         entries.Add(AuditEntryEntity.FromRecord(effective));

         if (outboxRows is not null)
         {
            outboxRows.Add(EfCoreAuditWriteHelper.CreateOutboxEntity(effective));
         }
      }

      var hasHeadChanges = false;

      if (newHeads is { Count: > 0 })
      {
         db.Set<AuditScopeHeadEntity>().AddRange(newHeads);
         hasHeadChanges = true;
      }

      if (headMap is not null && existingHeadKeys is { Count: > 0 })
      {
         hasHeadChanges = true;

         foreach (var key in existingHeadKeys)
         {
            var entry = db.Entry(headMap[key]);

            entry.Property(static h => h.LastSequence).IsModified = true;
            entry.Property(static h => h.LastHash).IsModified = true;
            entry.Property(static h => h.UpdatedAtUtcTicks).IsModified = true;
            entry.Property(static h => h.Version).IsModified = true;
         }
      }

      return (entries, outboxRows, hasHeadChanges);
   }

   private static bool IsTransientConcurrencyOrLock(Exception ex)
   {
      for (var current = ex; current is not null; current = current.InnerException)
      {
         if (current is DbUpdateConcurrencyException)
         {
            return true;
         }

         var message = current.Message;

         if (message.Contains("UNIQUE constraint", StringComparison.OrdinalIgnoreCase)
            || message.Contains("duplicate key", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Duplicate entry", StringComparison.OrdinalIgnoreCase)
            || message.Contains("database is locked", StringComparison.OrdinalIgnoreCase)
            || message.Contains("SQLITE_BUSY", StringComparison.OrdinalIgnoreCase)
            || message.Contains("SQLITE_LOCKED", StringComparison.OrdinalIgnoreCase)
            || message.Contains("deadlock", StringComparison.OrdinalIgnoreCase)
            || message.Contains("could not serialize", StringComparison.OrdinalIgnoreCase)
            || message.Contains("40P01", StringComparison.OrdinalIgnoreCase)
            || message.Contains("40001", StringComparison.OrdinalIgnoreCase)
            || message.Contains("1205", StringComparison.OrdinalIgnoreCase)
            || message.Contains("1213", StringComparison.OrdinalIgnoreCase))
         {
            return true;
         }
      }

      return false;
   }
}
