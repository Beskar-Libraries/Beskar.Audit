using System.Diagnostics.Metrics;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Telemetry;

/// <summary>
/// Built-in OpenTelemetry-compatible <see cref="Meter"/> instruments and lock-free atomic counters for Beskar.Audit.
/// </summary>
public sealed class AuditMetrics : IDisposable
{
   /// <summary>Canonical OpenTelemetry meter name.</summary>
   public const string MeterName = AuditActivitySource.Name;

   /// <summary>Shared default metrics instance.</summary>
   public static AuditMetrics Shared { get; } = new(isSharedInstance: true);

   private readonly Meter _meter;
   private readonly Counter<long> _recorded;
   private readonly Counter<long> _sinkErrors;
   private readonly Counter<long> _dropped;
   private readonly Counter<long> _retried;
   private readonly Counter<long> _alerts;
   private readonly Histogram<double> _writeDurationMs;
   private readonly Histogram<int> _batchSize;
   private readonly UpDownCounter<long> _bufferDepth;
   private readonly bool _isSharedInstance;

   private long _totalRecorded;
   private long _totalSinkErrors;
   private long _totalDropped;
   private long _totalRetried;
   private long _totalAlerts;
   private int _disposed;

   /// <summary>Total audit events recorded through this metrics instance.</summary>
   public long TotalRecorded => Volatile.Read(ref _totalRecorded);

   /// <summary>Total sink write errors observed.</summary>
   public long TotalSinkErrors => Volatile.Read(ref _totalSinkErrors);

   /// <summary>Total audit events dropped due to bounded buffer overflow.</summary>
   public long TotalDropped => Volatile.Read(ref _totalDropped);

   /// <summary>Total sink retry attempts executed.</summary>
   public long TotalRetried => Volatile.Read(ref _totalRetried);

   /// <summary>Total anomaly alerts emitted.</summary>
   public long TotalAlerts => Volatile.Read(ref _totalAlerts);

   /// <summary>Creates a new metrics instance backed by a dedicated <see cref="Meter"/>.</summary>
   public AuditMetrics()
      : this(isSharedInstance: false)
   {
   }

   private AuditMetrics(bool isSharedInstance)
   {
      _isSharedInstance = isSharedInstance;
      _meter = new Meter(MeterName, AuditActivitySource.Version);

      _recorded = _meter.CreateCounter<long>("beskar.audit.recorded", "{events}", "Total audit events recorded");
      _sinkErrors = _meter.CreateCounter<long>("beskar.audit.sink.errors", "{errors}", "Total sink write errors");
      _dropped = _meter.CreateCounter<long>("beskar.audit.sink.dropped", "{events}", "Audit events dropped by bounded buffers");
      _retried = _meter.CreateCounter<long>("beskar.audit.sink.retries", "{retries}", "Audit sink retry attempts");
      _alerts = _meter.CreateCounter<long>("beskar.audit.alerts", "{alerts}", "Real-time anomaly alerts triggered");
      _writeDurationMs = _meter.CreateHistogram<double>("beskar.audit.write.duration_ms", "ms", "Audit write latency");
      _batchSize = _meter.CreateHistogram<int>("beskar.audit.batch.size", "{events}", "Batch size flushed to sinks");
      _bufferDepth = _meter.CreateUpDownCounter<long>("beskar.audit.buffer.depth", "{events}", "Current buffered audit queue depth");
   }

   /// <summary>Records a completed audit write with its event code, severity, and latency in milliseconds.</summary>
   public void RecordEvent(string eventCode, AuditSeverity severity, double durationMs)
   {
      Interlocked.Increment(ref _totalRecorded);

      if (_recorded.Enabled)
      {
         _recorded.Add(
            1,
            new KeyValuePair<string, object?>("event.code", eventCode),
            new KeyValuePair<string, object?>("severity", severity.ToFastString()));
      }

      if (_writeDurationMs.Enabled)
      {
         _writeDurationMs.Record(durationMs, new KeyValuePair<string, object?>("event.code", eventCode));
      }
   }

   /// <summary>Records a sink write failure for <paramref name="sinkName"/>.</summary>
   public void RecordSinkError(string sinkName)
   {
      Interlocked.Increment(ref _totalSinkErrors);

      if (_sinkErrors.Enabled)
      {
         _sinkErrors.Add(1, new KeyValuePair<string, object?>("sink", sinkName));
      }
   }

   /// <summary>Records <paramref name="count"/> dropped audit events.</summary>
   public void RecordDropped(int count = 1)
   {
      Interlocked.Add(ref _totalDropped, count);

      if (_dropped.Enabled)
      {
         _dropped.Add(count);
      }
   }

   /// <summary>Records a sink retry attempt for <paramref name="sinkName"/>.</summary>
   public void RecordRetry(string sinkName)
   {
      Interlocked.Increment(ref _totalRetried);

      if (_retried.Enabled)
      {
         _retried.Add(1, new KeyValuePair<string, object?>("sink", sinkName));
      }
   }

   /// <summary>Records an anomaly alert triggered by <paramref name="ruleId"/>.</summary>
   public void RecordAlert(string ruleId, AuditSeverity severity)
   {
      Interlocked.Increment(ref _totalAlerts);

      if (_alerts.Enabled)
      {
         _alerts.Add(
            1,
            new KeyValuePair<string, object?>("rule.id", ruleId),
            new KeyValuePair<string, object?>("severity", severity.ToFastString()));
      }
   }

   /// <summary>Records the size of a batch flushed to a sink.</summary>
   public void RecordBatchFlushed(int count)
   {
      if (_batchSize.Enabled)
      {
         _batchSize.Record(count);
      }
   }

   /// <summary>Adjusts the current buffered queue depth by <paramref name="delta"/>.</summary>
   public void AdjustBufferDepth(long delta)
   {
      if (_bufferDepth.Enabled)
      {
         _bufferDepth.Add(delta);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_isSharedInstance)
      {
         return;
      }

      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _meter.Dispose();
   }
}
