using System.Globalization;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Internal;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Outbox;

/// <summary>
/// Polls pending <see cref="AuditOutboxEntity"/> rows and delivers them reliably (at-least-once)
/// to a downstream <see cref="IAuditSink"/> with exponential backoff, relational lease claiming, and dead-letter handling.
/// </summary>
public sealed class EfCoreAuditOutboxRelay<TContext>
   where TContext : DbContext
{
   private const int MaxStoredErrorLength = 1000;
   private static readonly TimeSpan DefaultLeaseDuration = TimeSpan.FromSeconds(30);

   private readonly IDbContextFactory<TContext> _factory;
   private readonly IAuditSink _targetSink;
   private readonly EfCoreAuditOutboxRelayOptions _options;

   /// <summary>Creates an outbox relay draining <typeparamref name="TContext"/> into <paramref name="targetSink"/>.</summary>
   public EfCoreAuditOutboxRelay(
      IDbContextFactory<TContext> dbFactory,
      IAuditSink targetSink,
      EfCoreAuditOutboxRelayOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(dbFactory);
      ArgumentNullException.ThrowIfNull(targetSink);

      _factory = dbFactory;
      _targetSink = targetSink;
      _options = options ?? new EfCoreAuditOutboxRelayOptions();
   }

   /// <summary>Processes a single due batch of pending outbox rows and returns delivery counters.</summary>
   public async ValueTask<EfCoreAuditOutboxBatchResult> ProcessBatchAsync(CancellationToken ct = default)
   {
      await using var db = await _factory.CreateDbContextAsync(ct).ConfigureAwait(false);

      var timeProvider = _options.TimeProvider ?? TimeProvider.System;
      var now = timeProvider.GetUtcNow();
      var nowTicks = now.UtcTicks;
      var batchSize = Math.Max(1, _options.BatchSize);
      var maxAttempts = Math.Max(1, _options.MaxAttempts);
      var isRelational = db.Database.IsRelational();
      var leaseUntilTicks = now.UtcTicks > DateTimeOffset.MaxValue.UtcTicks - DefaultLeaseDuration.Ticks
         ? DateTimeOffset.MaxValue.UtcTicks
         : (now + DefaultLeaseDuration).UtcTicks;

      var pending = await db.Set<AuditOutboxEntity>()
         .Where(o => o.ProcessedAtUtcTicks == null && !o.DeadLettered && o.NextAttemptAtUtcTicks <= nowTicks)
         .OrderBy(o => o.CreatedAtUtcTicks)
         .Take(batchSize)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      if (pending.Count == 0)
      {
         return new EfCoreAuditOutboxBatchResult(0, 0, 0);
      }

      var processed = 0;
      var failed = 0;
      var deadLettered = 0;
      var hasStateChanges = false;

      try
      {
         for (var i = 0; i < pending.Count; i++)
         {
            var item = pending[i];

            if (isRelational)
            {
               var itemId = item.Id;
               var expectedNextAttemptTicks = item.NextAttemptAtUtcTicks;

               var claimed = await db.Set<AuditOutboxEntity>()
                  .Where(o => o.Id == itemId
                     && o.ProcessedAtUtcTicks == null
                     && !o.DeadLettered
                     && o.NextAttemptAtUtcTicks == expectedNextAttemptTicks)
                  .ExecuteUpdateAsync(
                     setters => setters.SetProperty(o => o.NextAttemptAtUtcTicks, leaseUntilTicks),
                     ct)
                  .ConfigureAwait(false);

               if (claimed == 0)
               {
                  db.Entry(item).State = EntityState.Detached;
                  continue;
               }

               var nextAttemptProperty = db.Entry(item).Property(static o => o.NextAttemptAtUtcTicks);
               nextAttemptProperty.CurrentValue = leaseUntilTicks;
               nextAttemptProperty.OriginalValue = leaseUntilTicks;
               nextAttemptProperty.IsModified = false;
            }

            try
            {
               if (!EfCoreOutboxJsonCodec.TryDeserialize(item.PayloadLineJson.AsSpan(), out var record) || record is null)
               {
                  throw new FormatException(
                     string.Create(CultureInfo.InvariantCulture, $"Corrupt audit outbox JSON for entry {item.AuditEntryId}."));
               }

               await _targetSink.WriteAsync(record, ct).ConfigureAwait(false);

               item.ProcessedAtUtcTicks = timeProvider.GetUtcNow().UtcTicks;
               item.LastError = null;
               processed++;
               hasStateChanges = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               item.AttemptCount++;
               item.LastError = ex.Message.Length > MaxStoredErrorLength
                  ? ex.Message[..MaxStoredErrorLength]
                  : ex.Message;

               if (item.AttemptCount >= maxAttempts)
               {
                  item.DeadLettered = true;
                  deadLettered++;
               }
               else
               {
                  var exponent = Math.Min(item.AttemptCount - 1, 30);
                  var multiplier = 1L << exponent;
                  var rawDelayMs = _options.BaseRetryDelay.TotalMilliseconds * multiplier;
                  var clampedDelayMs = Math.Min(_options.MaxRetryDelay.TotalMilliseconds, Math.Max(0, rawDelayMs));
                  var delay = TimeSpan.FromMilliseconds(clampedDelayMs);

                  item.NextAttemptAtUtcTicks = (timeProvider.GetUtcNow() + delay).UtcTicks;
               }

               failed++;
               hasStateChanges = true;
               InvokeDeliveryErrorSafely(ex);
            }
         }
      }
      catch (OperationCanceledException) when (hasStateChanges)
      {
         await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
         throw;
      }

      if (hasStateChanges)
      {
         await db.SaveChangesAsync(ct).ConfigureAwait(false);
      }

      return new EfCoreAuditOutboxBatchResult(processed, failed, deadLettered);
   }

   /// <summary>Returns the count of unprocessed, non-dead-lettered outbox rows currently queued.</summary>
   public async ValueTask<long> GetPendingCountAsync(CancellationToken ct = default)
   {
      await using var db = await _factory.CreateDbContextAsync(ct).ConfigureAwait(false);

      return await db.Set<AuditOutboxEntity>()
         .AsNoTracking()
         .LongCountAsync(o => o.ProcessedAtUtcTicks == null && !o.DeadLettered, ct)
         .ConfigureAwait(false);
   }

   /// <summary>Returns the count of dead-lettered outbox rows requiring operator intervention.</summary>
   public async ValueTask<long> GetDeadLetterCountAsync(CancellationToken ct = default)
   {
      await using var db = await _factory.CreateDbContextAsync(ct).ConfigureAwait(false);

      return await db.Set<AuditOutboxEntity>()
         .AsNoTracking()
         .LongCountAsync(o => o.DeadLettered && o.ProcessedAtUtcTicks == null, ct)
         .ConfigureAwait(false);
   }

   /// <summary>Resets all dead-lettered rows back to pending for immediate retry and returns the requeued count.</summary>
   public async ValueTask<int> RequeueDeadLettersAsync(CancellationToken ct = default)
   {
      await using var db = await _factory.CreateDbContextAsync(ct).ConfigureAwait(false);

      var timeProvider = _options.TimeProvider ?? TimeProvider.System;
      var nowTicks = timeProvider.GetUtcNow().UtcTicks;

      var deadLetters = db.Set<AuditOutboxEntity>()
         .Where(o => o.DeadLettered && o.ProcessedAtUtcTicks == null);

      if (db.Database.IsRelational())
      {
         return await deadLetters
            .ExecuteUpdateAsync(
               setters => setters
                  .SetProperty(o => o.DeadLettered, false)
                  .SetProperty(o => o.AttemptCount, 0)
                  .SetProperty(o => o.NextAttemptAtUtcTicks, nowTicks)
                  .SetProperty(o => o.LastError, (string?)null),
               ct)
            .ConfigureAwait(false);
      }

      var rows = await deadLetters.ToListAsync(ct).ConfigureAwait(false);

      if (rows.Count == 0)
      {
         return 0;
      }

      for (var i = 0; i < rows.Count; i++)
      {
         var row = rows[i];

         row.DeadLettered = false;
         row.AttemptCount = 0;
         row.NextAttemptAtUtcTicks = nowTicks;
         row.LastError = null;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);

      return rows.Count;
   }

   private void InvokeDeliveryErrorSafely(Exception exception)
   {
      var callback = _options.OnDeliveryError;

      if (callback is null)
      {
         return;
      }

      try
      {
         callback(exception);
      }
      catch
      {
         // Never let a user error callback discard already-processed outbox items.
      }
   }
}
