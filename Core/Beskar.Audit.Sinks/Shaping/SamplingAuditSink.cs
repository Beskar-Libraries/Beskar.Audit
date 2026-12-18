using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Shaping;

/// <summary>
/// High-volume noise-control sink retaining 100% of important events while sampling low-severity chatter
/// either probabilistically or deterministically by trace/correlation key.
/// </summary>
public sealed class SamplingAuditSink : IAuditFlushableSink
{
   private readonly IAuditSink _inner;
   private readonly SamplingAuditSinkOptions _options;

   private long _kept;
   private long _sampledOut;

   /// <summary>Creates a sampling audit sink wrapping <paramref name="inner"/>.</summary>
   public SamplingAuditSink(
      IAuditSink inner,
      SamplingAuditSinkOptions? options = null)
   {
      _inner = inner ?? throw new ArgumentNullException(nameof(inner));
      _options = options ?? new SamplingAuditSinkOptions();

      ValidateSampleRate(_options.DefaultSampleRate, nameof(options));

      foreach (var entry in _options.SeveritySampleRates)
      {
         ValidateSampleRate(entry.Value, nameof(options));
      }

      foreach (var entry in _options.EventCodeSampleRates)
      {
         ValidateSampleRate(entry.Value, nameof(options));
      }
   }

   /// <summary>Total number of audit records retained and forwarded.</summary>
   public long TotalKept => Volatile.Read(ref _kept);

   /// <summary>Total number of audit records dropped by sampling.</summary>
   public long TotalSampledOut => Volatile.Read(ref _sampledOut);

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (ShouldKeep(record))
      {
         Interlocked.Increment(ref _kept);
         return _inner.WriteAsync(record, ct);
      }

      Interlocked.Increment(ref _sampledOut);
      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return ValueTask.CompletedTask;
      }

      List<AuditRecord>? kept = null;
      var keptCount = 0;
      var skippedAny = false;

      for (var i = 0; i < records.Count; i++)
      {
         var record = records[i] ?? throw new ArgumentNullException(nameof(records));

         if (ShouldKeep(record))
         {
            keptCount++;

            if (skippedAny && kept is null)
            {
               kept = new List<AuditRecord>(records.Count - i);
            }

            kept?.Add(record);
         }
         else
         {
            skippedAny = true;

            if (kept is null && keptCount > 0)
            {
               kept = new List<AuditRecord>(records.Count - 1);

               for (var k = 0; k < i; k++)
               {
                  kept.Add(records[k]);
               }
            }
         }
      }

      var droppedCount = records.Count - keptCount;

      if (keptCount > 0)
      {
         Interlocked.Add(ref _kept, keptCount);
      }

      if (droppedCount > 0)
      {
         Interlocked.Add(ref _sampledOut, droppedCount);
      }

      if (keptCount == 0)
      {
         return ValueTask.CompletedTask;
      }

      return kept is null
         ? _inner.WriteBatchAsync(records, ct)
         : _inner.WriteBatchAsync(kept, ct);
   }

   /// <inheritdoc />
   public ValueTask FlushAsync(CancellationToken ct = default)
      => _inner is IAuditFlushableSink flushable ? flushable.FlushAsync(ct) : ValueTask.CompletedTask;

   private bool ShouldKeep(AuditRecord record)
   {
      if (record.Severity >= _options.AlwaysKeepMinSeverity)
      {
         return true;
      }

      double rate;

      if (_options.EventCodeSampleRates.Count > 0
         && _options.EventCodeSampleRates.TryGetValue(record.EventCode, out var codeRate))
      {
         rate = codeRate;
      }
      else if (_options.SeveritySampleRates.TryGetValue(record.Severity, out var severityRate))
      {
         rate = severityRate;
      }
      else
      {
         rate = _options.DefaultSampleRate;
      }

      if (rate >= 1.0)
      {
         return true;
      }

      if (rate <= 0.0)
      {
         return false;
      }

      var key = _options.DeterministicKeySelector?.Invoke(record);

      if (!string.IsNullOrEmpty(key))
      {
         var hash = ComputeFnv1A(key.AsSpan());
         var bucket = hash / (double)uint.MaxValue;
         return bucket < rate;
      }

      return Random.Shared.NextDouble() < rate;
   }

   private static uint ComputeFnv1A(ReadOnlySpan<char> span)
   {
      var hash = 2166136261u;

      for (var i = 0; i < span.Length; i++)
      {
         hash ^= span[i];
         hash *= 16777619u;
      }

      hash ^= hash >> 16;
      hash *= 0x85ebca6bu;
      hash ^= hash >> 13;
      hash *= 0xc2b2ae35u;
      hash ^= hash >> 16;

      return hash;
   }

   private static void ValidateSampleRate(double rate, string paramName)
   {
      if (!double.IsFinite(rate) || rate < 0.0 || rate > 1.0)
      {
         throw new ArgumentOutOfRangeException(paramName, rate, "Sample rate must be a finite number between 0.0 and 1.0.");
      }
   }
}
