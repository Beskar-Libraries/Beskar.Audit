using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Internal;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Stores;

/// <summary>
/// Indexed EF Core <see cref="IAuditReader"/>, <see cref="IAuditPurgeable"/>, and <see cref="IAuditCheckpointStore"/>
/// supporting keyset pagination, full &amp; incremental hash-chain verification, signed checkpoints, and retention purging.
/// </summary>
public sealed class EfCoreAuditReader<TContext> : IAuditReader, IAuditPurgeable, IAuditCheckpointStore
   where TContext : DbContext
{
   private readonly TContext? _scopedDb;
   private readonly IDbContextFactory<TContext>? _factory;
   private readonly IAuditHasher? _hasher;
   private readonly TimeProvider _timeProvider;

   /// <summary>Creates a reader bound to a scoped <typeparamref name="TContext"/> instance.</summary>
   public EfCoreAuditReader(
      TContext dbContext,
      IAuditHasher? hasher = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(dbContext);

      _scopedDb = dbContext;
      _hasher = hasher;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <summary>Creates a reader backed by an <see cref="IDbContextFactory{TContext}"/> for thread-safe concurrent queries.</summary>
   public EfCoreAuditReader(
      IDbContextFactory<TContext> dbFactory,
      IAuditHasher? hasher = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(dbFactory);

      _factory = dbFactory;
      _hasher = hasher;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var ascending = query.SortDirection == AuditSortDirection.Ascending;
         var filtered = BuildQuery(db, query);

         if (query.Cursor is { } cursor)
         {
            var cursorTicks = cursor.OccurredAtUtcTicks;
            var cursorId = cursor.RecordId.Value;

            filtered = ascending
               ? filtered.Where(e => e.OccurredAtUtcTicks >= cursorTicks)
               : filtered.Where(e => e.OccurredAtUtcTicks <= cursorTicks);

            filtered = ascending
               ? filtered.OrderBy(e => e.OccurredAtUtcTicks).ThenBy(e => e.Id)
               : filtered.OrderByDescending(e => e.OccurredAtUtcTicks).ThenByDescending(e => e.Id);

            var yielded = 0;
            var limit = query.Limit;

            await foreach (var row in filtered.AsAsyncEnumerable().WithCancellation(ct).ConfigureAwait(false))
            {
               if (row.OccurredAtUtcTicks == cursorTicks)
               {
                  var idComparison = row.Id.CompareTo(cursorId);

                  if (ascending ? idComparison <= 0 : idComparison >= 0)
                  {
                     continue;
                  }
               }

               yield return row.ToRecord();
               yielded++;

               if (limit > 0 && yielded >= limit)
               {
                  yield break;
               }
            }

            yield break;
         }

         filtered = ascending
            ? filtered.OrderBy(e => e.OccurredAtUtcTicks).ThenBy(e => e.Id)
            : filtered.OrderByDescending(e => e.OccurredAtUtcTicks).ThenByDescending(e => e.Id);

         if (query.Offset > 0)
         {
            filtered = filtered.Skip(query.Offset);
         }

         if (query.Limit > 0)
         {
            var rows = await filtered.Take(query.Limit).ToListAsync(ct).ConfigureAwait(false);

            for (var i = 0; i < rows.Count; i++)
            {
               yield return rows[i].ToRecord();
            }

            yield break;
         }

         await foreach (var row in filtered.AsAsyncEnumerable().WithCancellation(ct).ConfigureAwait(false))
         {
            yield return row.ToRecord();
         }
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
      => EfCoreAuditPaging.QueryPageAsync(this, query, ct);

   /// <inheritdoc />
   public async ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         return await BuildQuery(db, query).LongCountAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
      => VerifyChainAsync(scope, expectedCheckpoint: null, checkpointVerifier: null, ct);

   /// <summary>
   /// Verifies the full hash chain for <paramref name="scope"/>, optionally validating against
   /// a cryptographically signed <paramref name="expectedCheckpoint"/>.
   /// </summary>
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier = null,
      CancellationToken ct = default)
      => EfCoreChainVerificationHelper.VerifyRangeAsync(
         QueryChainOrderedAsync(scope, minSequenceExclusive: 0, ct),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint,
         checkpointVerifier,
         _hasher,
         ct);

   /// <summary>
   /// Loads the latest persisted checkpoint for <paramref name="scope"/> and verifies the scope's hash chain against it.
   /// </summary>
   public async ValueTask<AuditChainVerificationResult> VerifyChainWithLatestCheckpointAsync(
      AuditScopeKey scope,
      IAuditCheckpointSigner checkpointVerifier,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(checkpointVerifier);

      var checkpoint = await GetLatestCheckpointAsync(scope, ct).ConfigureAwait(false);

      return await VerifyChainAsync(scope, checkpoint, checkpointVerifier, ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Performs O(delta) verification starting after a cryptographically verified <paramref name="startCheckpoint"/>.
   /// </summary>
   public async ValueTask<AuditChainVerificationResult> VerifyRangeFromCheckpointAsync(
      AuditCheckpoint startCheckpoint,
      IAuditCheckpointSigner checkpointVerifier,
      AuditCheckpoint? endCheckpoint = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(startCheckpoint);
      ArgumentNullException.ThrowIfNull(checkpointVerifier);

      if (_hasher is null)
      {
         throw new InvalidOperationException(
            "Verifying from a signed checkpoint requires a non-null IAuditHasher instance.");
      }

      if (!EfCoreChainVerificationHelper.VerifyCheckpointSignature(startCheckpoint, checkpointVerifier, _hasher))
      {
         return AuditChainVerificationResult.Failed(
            0,
            AuditSequenceNumber.Genesis,
            AuditHash.Empty,
            null,
            AuditChainFailureReason.InvalidSignature,
            "Start checkpoint cryptographic signature is invalid.");
      }

      return await EfCoreChainVerificationHelper.VerifyRangeAsync(
         QueryChainOrderedAsync(startCheckpoint.Scope, startCheckpoint.UpToSequence.Value, ct),
         startCheckpoint.UpToSequence.Next(),
         startCheckpoint.HeadHash,
         endCheckpoint,
         checkpointVerifier,
         _hasher,
         ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Creates and persists a cryptographically signed <see cref="AuditCheckpoint"/> anchoring the latest chain head
   /// for <paramref name="scope"/>.
   /// </summary>
   public async ValueTask<AuditCheckpoint?> CreateAndStoreCheckpointAsync(
      AuditScopeKey scope,
      IAuditCheckpointSigner signer,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(signer);

      if (_hasher is null)
      {
         throw new InvalidOperationException(
            "Creating a signed checkpoint requires a non-null IAuditHasher instance.");
      }

      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var scopeKeyText = scope.ToString();

         var head = await db.Set<AuditScopeHeadEntity>()
            .AsNoTracking()
            .FirstOrDefaultAsync(h => h.ScopeKey == scopeKeyText, ct)
            .ConfigureAwait(false);

         AuditSequenceNumber upToSequence;
         AuditHash headHash;

         if (head is not null
            && head.LastSequence > 0
            && AuditHash.TryParse(head.LastHash, CultureInfo.InvariantCulture, out var parsedHeadHash))
         {
            upToSequence = new AuditSequenceNumber(head.LastSequence);
            headHash = parsedHeadHash;
         }
         else
         {
            var entriesQuery = FilterByScope(db.Set<AuditEntryEntity>().AsNoTracking(), scope)
               .Where(e => e.Hash != null);

            var latest = await entriesQuery
               .OrderByDescending(e => e.ScopeSequence)
               .ThenByDescending(e => e.OccurredAtUtcTicks)
               .FirstOrDefaultAsync(ct)
               .ConfigureAwait(false);

            if (latest is null
               || !AuditHash.TryParse(latest.Hash, CultureInfo.InvariantCulture, out var parsedLatestHash))
            {
               return null;
            }

            var sequenceValue = latest.ScopeSequence > 0
               ? latest.ScopeSequence
               : await entriesQuery.LongCountAsync(ct).ConfigureAwait(false);

            upToSequence = new AuditSequenceNumber(sequenceValue);
            headHash = parsedLatestHash;
         }

         var checkpoint = EfCoreChainVerificationHelper.CreateCheckpoint(
            scope,
            upToSequence,
            headHash,
            signer,
            _hasher,
            _timeProvider.GetUtcNow());

         db.Set<AuditCheckpointEntity>().Add(AuditCheckpointEntity.FromCheckpoint(checkpoint));
         await db.SaveChangesAsync(ct).ConfigureAwait(false);

         return checkpoint;
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask SaveCheckpointAsync(AuditCheckpoint checkpoint, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);

      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         db.Set<AuditCheckpointEntity>().Add(AuditCheckpointEntity.FromCheckpoint(checkpoint));
         await db.SaveChangesAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask<AuditCheckpoint?> GetLatestCheckpointAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
   {
      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var scopeType = scope.ScopeType ?? string.Empty;
         var scopeId = scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue;

         var entity = await db.Set<AuditCheckpointEntity>()
            .AsNoTracking()
            .Where(c => c.ScopeType == scopeType && c.ScopeId == scopeId)
            .OrderByDescending(c => c.UpToSequence)
            .ThenByDescending(c => c.SignedAtUtcTicks)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);

         return entity?.ToCheckpoint();
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditCheckpoint> GetCheckpointsAsync(
      AuditScopeKey scope,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var scopeType = scope.ScopeType ?? string.Empty;
         var scopeId = scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue;

         var query = db.Set<AuditCheckpointEntity>()
            .AsNoTracking()
            .Where(c => c.ScopeType == scopeType && c.ScopeId == scopeId)
            .OrderBy(c => c.UpToSequence)
            .ThenBy(c => c.SignedAtUtcTicks);

         await foreach (var entity in query.AsAsyncEnumerable().WithCancellation(ct).ConfigureAwait(false))
         {
            yield return entity.ToCheckpoint();
         }
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask<long> PurgeExpiredAsync(
      AuditRetentionPolicy policy,
      DateTimeOffset? nowUtc = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(policy);

      var now = nowUtc ?? _timeProvider.GetUtcNow();

      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var totalDeleted = 0L;
         var holds = ExtractLegalHolds(policy);
         var overriddenCategories = ExtractKeys(policy.CategoryRetention);

         foreach (var entry in policy.CategoryRetention)
         {
            if (entry.Value <= TimeSpan.Zero)
            {
               continue;
            }

            var cutoffTicks = (now - entry.Value).UtcTicks;
            var category = entry.Key;

            var query = ExcludeLegalHolds(
               db.Set<AuditEntryEntity>().Where(e => e.Category == category && e.OccurredAtUtcTicks < cutoffTicks),
               holds);

            totalDeleted += await DeleteMatchingAsync(db, query, ct).ConfigureAwait(false);
         }

         var allSeverities = AuditSeverity.GetAllValues();

         for (var i = 0; i < allSeverities.Length; i++)
         {
            var severity = allSeverities[i];
            var ttl = policy.SeverityRetention.TryGetValue(severity, out var configuredTtl)
               ? configuredTtl
               : policy.DefaultRetention;

            if (ttl <= TimeSpan.Zero)
            {
               continue;
            }

            var cutoffTicks = (now - ttl).UtcTicks;
            var severityByte = (byte)severity;

            var query = ExcludeLegalHolds(
               db.Set<AuditEntryEntity>().Where(e => e.Severity == severityByte && e.OccurredAtUtcTicks < cutoffTicks),
               holds);

            if (overriddenCategories.Length > 0)
            {
               query = query.Where(e => !overriddenCategories.Contains(e.Category));
            }

            totalDeleted += await DeleteMatchingAsync(db, query, ct).ConfigureAwait(false);
         }

         return totalDeleted;
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   private async IAsyncEnumerable<AuditRecord> QueryChainOrderedAsync(
      AuditScopeKey scope,
      long minSequenceExclusive,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      TContext? owned = null;
      var db = _scopedDb ?? (owned = await _factory!.CreateDbContextAsync(ct).ConfigureAwait(false));

      try
      {
         var query = FilterByScope(db.Set<AuditEntryEntity>().AsNoTracking(), scope);

         if (minSequenceExclusive > 0)
         {
            query = query.Where(e => e.ScopeSequence > minSequenceExclusive);
         }

         query = query
            .OrderBy(e => e.ScopeSequence)
            .ThenBy(e => e.OccurredAtUtcTicks)
            .ThenBy(e => e.Id);

         await foreach (var row in query.AsAsyncEnumerable().WithCancellation(ct).ConfigureAwait(false))
         {
            yield return row.ToRecord();
         }
      }
      finally
      {
         if (owned is not null)
         {
            await owned.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   private static IQueryable<AuditEntryEntity> FilterByScope(
      IQueryable<AuditEntryEntity> query,
      AuditScopeKey scope)
   {
      if (scope.IsGlobal)
      {
         return query.Where(e => e.ScopeId == null);
      }

      var scopeId = scope.ScopeId;
      var scopeType = scope.ScopeType;

      return string.IsNullOrEmpty(scopeType)
         ? query.Where(e => e.ScopeType == null && e.ScopeId == scopeId)
         : query.Where(e => e.ScopeType == scopeType && e.ScopeId == scopeId);
   }

   private static IQueryable<AuditEntryEntity> BuildQuery(TContext db, AuditQuery query)
   {
      IQueryable<AuditEntryEntity> filtered = db.Set<AuditEntryEntity>().AsNoTracking();

      if (!string.IsNullOrEmpty(query.ScopeType))
      {
         filtered = filtered.Where(e => e.ScopeType == query.ScopeType);
      }

      if (!string.IsNullOrEmpty(query.ScopeId))
      {
         filtered = filtered.Where(e => e.ScopeId == query.ScopeId);
      }

      if (!string.IsNullOrEmpty(query.ActorId))
      {
         filtered = filtered.Where(e => e.ActorId == query.ActorId);
      }

      if (!string.IsNullOrEmpty(query.TargetId))
      {
         filtered = filtered.Where(e => e.TargetId == query.TargetId);
      }

      if (!string.IsNullOrEmpty(query.SubjectId))
      {
         filtered = filtered.Where(e => e.SubjectId == query.SubjectId);
      }

      if (!string.IsNullOrEmpty(query.Category))
      {
         filtered = filtered.Where(e => e.Category == query.Category);
      }

      if (query.OperationId.HasValue)
      {
         var operationGuid = query.OperationId.Value.Value;
         filtered = filtered.Where(e => e.OperationId == operationGuid);
      }

      if (query.MinSeverity.HasValue)
      {
         var minSeverity = (byte)query.MinSeverity.Value;
         filtered = filtered.Where(e => e.Severity >= minSeverity);
      }

      if (query.FromUtc.HasValue)
      {
         var fromTicks = query.FromUtc.Value.UtcTicks;
         filtered = filtered.Where(e => e.OccurredAtUtcTicks >= fromTicks);
      }

      if (query.ToUtc.HasValue)
      {
         var toTicks = query.ToUtc.Value.UtcTicks;
         filtered = filtered.Where(e => e.OccurredAtUtcTicks <= toTicks);
      }

      if (query.EventCodes is { Count: > 0 })
      {
         var codes = query.EventCodes as string[] ?? [.. query.EventCodes];
         filtered = filtered.Where(e => codes.Contains(e.EventCode));
      }

      if (!string.IsNullOrWhiteSpace(query.SearchText))
      {
         var searchText = query.SearchText;

         filtered = filtered.Where(e =>
            (e.Message != null && e.Message.Contains(searchText))
            || e.EventCode.Contains(searchText)
            || e.PayloadJson.Contains(searchText)
            || (e.ExtraJson != null && e.ExtraJson.Contains(searchText)));
      }

      return filtered;
   }

   private static IQueryable<AuditEntryEntity> ExcludeLegalHolds(
      IQueryable<AuditEntryEntity> query,
      AuditScopeKey[] holds)
   {
      for (var i = 0; i < holds.Length; i++)
      {
         var hold = holds[i];

         if (hold.IsGlobal)
         {
            query = query.Where(e => e.ScopeId != null);
         }
         else if (string.IsNullOrEmpty(hold.ScopeType))
         {
            var holdId = hold.ScopeId;
            query = query.Where(e => !(e.ScopeType == null && e.ScopeId == holdId));
         }
         else
         {
            var holdType = hold.ScopeType;
            var holdId = hold.ScopeId;
            query = query.Where(e => !(e.ScopeType == holdType && e.ScopeId == holdId));
         }
      }

      return query;
   }

   private static async ValueTask<int> DeleteMatchingAsync(
      DbContext db,
      IQueryable<AuditEntryEntity> query,
      CancellationToken ct)
   {
      if (db.Database.IsRelational())
      {
         return await query.ExecuteDeleteAsync(ct).ConfigureAwait(false);
      }

      var rows = await query.ToListAsync(ct).ConfigureAwait(false);

      if (rows.Count == 0)
      {
         return 0;
      }

      db.Set<AuditEntryEntity>().RemoveRange(rows);
      await db.SaveChangesAsync(ct).ConfigureAwait(false);

      return rows.Count;
   }

   private static AuditScopeKey[] ExtractLegalHolds(AuditRetentionPolicy policy)
   {
      if (policy.LegalHoldScopes.Count == 0)
      {
         return [];
      }

      var holds = new AuditScopeKey[policy.LegalHoldScopes.Count];
      policy.LegalHoldScopes.CopyTo(holds);

      return holds;
   }

   private static string[] ExtractKeys(Dictionary<string, TimeSpan> dictionary)
   {
      if (dictionary.Count == 0)
      {
         return [];
      }

      var keys = new string[dictionary.Count];
      dictionary.Keys.CopyTo(keys, 0);

      return keys;
   }
}
