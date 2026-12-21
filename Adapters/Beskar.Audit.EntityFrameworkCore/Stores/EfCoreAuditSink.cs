using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.EntityFrameworkCore.Internal;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Stores;

/// <summary>
/// Scoped EF Core <see cref="IAuditSink"/> that enrolls audit entries, optional transactional hash-chain heads,
/// and optional outbox rows directly onto an active <typeparamref name="TContext"/>.
/// </summary>
public sealed class EfCoreAuditSink<TContext> : IAuditSink
   where TContext : DbContext
{
   private readonly TContext _db;
   private readonly EfCoreAuditSinkOptions _options;
   private readonly IAuditHasher? _hasher;

   /// <summary>Creates a scoped sink using <paramref name="dbContext"/> and basic save settings.</summary>
   public EfCoreAuditSink(
      TContext dbContext,
      bool autoSaveChanges = false,
      IAuditHasher? hasher = null)
      : this(dbContext, new EfCoreAuditSinkOptions { AutoSaveChanges = autoSaveChanges }, hasher)
   {
   }

   /// <summary>Creates a scoped sink configured with <paramref name="options"/>.</summary>
   public EfCoreAuditSink(
      TContext dbContext,
      EfCoreAuditSinkOptions options,
      IAuditHasher? hasher = null)
   {
      ArgumentNullException.ThrowIfNull(dbContext);
      ArgumentNullException.ThrowIfNull(options);

      if (options.EnableTransactionalHashChain && hasher is null)
      {
         throw new InvalidOperationException(
            "EnableTransactionalHashChain requires a non-null IAuditHasher instance.");
      }

      _db = dbContext;
      _options = options;
      _hasher = hasher;
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      var batch = new EfCorePendingAuditBatch();

      try
      {
         var staged = await EfCoreAuditWriteHelper.StageRecordWithTrackingAsync(
            _db,
            record,
            _options.EnableTransactionalHashChain,
            _options.EnableOutbox,
            _hasher,
            ct).ConfigureAwait(false);

         EfCoreAuditWriteHelper.TrackStagedItem(batch, staged);

         if (_options.AutoSaveChanges)
         {
            await _db.SaveChangesAsync(ct).ConfigureAwait(false);
         }
      }
      catch
      {
         EfCoreAuditWriteHelper.RollbackBatch(_db, batch);
         throw;
      }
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

      var batch = new EfCorePendingAuditBatch();

      try
      {
         for (var i = 0; i < records.Count; i++)
         {
            var staged = await EfCoreAuditWriteHelper.StageRecordWithTrackingAsync(
               _db,
               records[i],
               _options.EnableTransactionalHashChain,
               _options.EnableOutbox,
               _hasher,
               ct).ConfigureAwait(false);

            EfCoreAuditWriteHelper.TrackStagedItem(batch, staged);
         }

         if (_options.AutoSaveChanges)
         {
            await _db.SaveChangesAsync(ct).ConfigureAwait(false);
         }
      }
      catch
      {
         EfCoreAuditWriteHelper.RollbackBatch(_db, batch);
         throw;
      }
   }
}
