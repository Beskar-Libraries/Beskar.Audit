using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Shaping;

/// <summary>
/// Coalesces rapid bursts of identical low-severity audit events, emitting the first occurrence immediately
/// and writing a single summary record carrying <c>coalescedCount</c> once the window expires or on flush.
/// </summary>
public sealed class BurstDeduplicatingAuditSink(
   IAuditSink inner,
   BurstDeduplicatingAuditSinkOptions? options = null)
   : IAuditFlushableSink, IAsyncDisposable
{
   private readonly IAuditSink _inner = inner ?? throw new ArgumentNullException(nameof(inner));
   private readonly BurstDeduplicatingAuditSinkOptions _options = options ?? new BurstDeduplicatingAuditSinkOptions();
   private readonly Dictionary<string, AuditBurstBucket> _buckets = new(StringComparer.Ordinal);
   private readonly Lock _lock = new();

   private long _totalCoalesced;

   /// <summary>Total number of duplicate burst events suppressed and coalesced into summaries.</summary>
   public long TotalCoalesced => Volatile.Read(ref _totalCoalesced);

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (record.Severity >= _options.BypassMinSeverity)
      {
         await _inner.WriteAsync(record, ct).ConfigureAwait(false);
         return;
      }

      var now = _options.TimeProvider.GetUtcNow();
      var key = _options.KeySelector?.Invoke(record) ?? BuildDefaultKey(record);

      List<AuditRecord>? toEmit = null;
      var emitCurrentImmediately = false;

      using (_lock.EnterScope())
      {
         if (_buckets.TryGetValue(key, out var existing))
         {
            if ((now - existing.WindowStartUtc) < _options.Window)
            {
               existing.SuppressedCount++;
               existing.LastSeenUtc = now;
               Interlocked.Increment(ref _totalCoalesced);
               return;
            }

            if (existing.SuppressedCount > 0)
            {
               toEmit ??= [];
               toEmit.Add(BuildCoalescedSummary(existing, now));
            }

            existing.Template = record;
            existing.WindowStartUtc = now;
            existing.LastSeenUtc = now;
            existing.SuppressedCount = 0;
            emitCurrentImmediately = true;
         }
         else
         {
            if (_buckets.Count >= _options.MaxTrackedKeys)
            {
               PruneExpiredLocked(now, ref toEmit);
            }

            if (_buckets.Count < _options.MaxTrackedKeys)
            {
               _buckets[key] = new AuditBurstBucket(record, now);
            }

            emitCurrentImmediately = true;
         }
      }

      if (toEmit is { Count: > 0 })
      {
         for (var i = 0; i < toEmit.Count; i++)
         {
            await _inner.WriteAsync(toEmit[i], ct).ConfigureAwait(false);
         }
      }

      if (emitCurrentImmediately)
      {
         await _inner.WriteAsync(record, ct).ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      await FlushSummariesAsync(flushAll: true, ct).ConfigureAwait(false);

      if (_inner is IAuditFlushableSink flushable)
      {
         await flushable.FlushAsync(ct).ConfigureAwait(false);
      }
   }

   /// <summary>Flushes pending coalesced summary records and returns the number of summaries emitted.</summary>
   public async ValueTask<int> FlushSummariesAsync(bool flushAll = true, CancellationToken ct = default)
   {
      var now = _options.TimeProvider.GetUtcNow();
      List<AuditRecord>? toEmit = null;

      using (_lock.EnterScope())
      {
         if (flushAll)
         {
            foreach (var bucket in _buckets.Values)
            {
               if (bucket.SuppressedCount > 0)
               {
                  toEmit ??= [];
                  toEmit.Add(BuildCoalescedSummary(bucket, now));
               }
            }

            _buckets.Clear();
         }
         else
         {
            PruneExpiredLocked(now, ref toEmit);
         }
      }

      if (toEmit is { Count: > 0 })
      {
         await _inner.WriteBatchAsync(toEmit, ct).ConfigureAwait(false);
         return toEmit.Count;
      }

      return 0;
   }

   /// <inheritdoc />
   public ValueTask DisposeAsync()
      => FlushAsync(CancellationToken.None);

   private void PruneExpiredLocked(DateTimeOffset now, ref List<AuditRecord>? toEmit)
   {
      List<string>? expiredKeys = null;

      foreach (var entry in _buckets)
      {
         if ((now - entry.Value.WindowStartUtc) >= _options.Window)
         {
            expiredKeys ??= [];
            expiredKeys.Add(entry.Key);

            if (entry.Value.SuppressedCount > 0)
            {
               toEmit ??= [];
               toEmit.Add(BuildCoalescedSummary(entry.Value, now));
            }
         }
      }

      if (expiredKeys is not null)
      {
         for (var i = 0; i < expiredKeys.Count; i++)
         {
            _buckets.Remove(expiredKeys[i]);
         }
      }
   }

   private static AuditRecord BuildCoalescedSummary(AuditBurstBucket bucket, DateTimeOffset now)
   {
      var source = bucket.Template;
      var spanSeconds = Math.Max(0.001, (bucket.LastSeenUtc - bucket.WindowStartUtc).TotalSeconds);
      var extraBuffer = new ArrayBufferWriter<byte>(128);

      using (var writer = new Utf8JsonWriter(extraBuffer))
      {
         writer.WriteStartObject();
         writer.WriteNumber("coalescedCount"u8, bucket.SuppressedCount);
         writer.WriteString("windowStartUtc"u8, bucket.WindowStartUtc);
         writer.WriteString("windowEndUtc"u8, bucket.LastSeenUtc);

         if (!source.ExtraUtf8.IsEmpty)
         {
            writer.WritePropertyName("originalExtra"u8);
            writer.WriteRawValue(source.ExtraUtf8.Span, skipInputValidation: true);
         }

         writer.WriteEndObject();
         writer.Flush();
      }

      var baseMessage = source.Message ?? source.EventCode;

      return new AuditRecord
      {
         Id = AuditRecordId.NewId(now),
         OccurredAtUtc = now,
         EventCode = source.EventCode,
         EventVersion = source.EventVersion,
         Category = source.Category,
         Severity = source.Severity,
         ScopeType = source.ScopeType,
         ScopeId = source.ScopeId,
         ActorId = source.ActorId,
         TargetId = source.TargetId,
         SubjectId = source.SubjectId,
         Message = string.Create(
            CultureInfo.InvariantCulture,
            $"{baseMessage} [repeated {bucket.SuppressedCount} more time(s) over {spanSeconds:0.##}s]"),
         PayloadUtf8 = source.PayloadUtf8,
         ExtraUtf8 = extraBuffer.WrittenSpan.ToArray(),
         TraceId = source.TraceId,
         CorrelationId = source.CorrelationId,
         OperationId = source.OperationId,
         ClientIp = source.ClientIp,
         UserAgent = source.UserAgent
      };
   }

   private static string BuildDefaultKey(AuditRecord record)
   {
      Span<byte> payloadHash = stackalloc byte[32];
      SHA256.HashData(record.PayloadUtf8.Span, payloadHash);

      return $"{record.EventCode}|{record.ScopeKey}|{record.ActorId}|{record.TargetId}|{Convert.ToHexStringLower(payloadHash[..8])}";
   }
}
