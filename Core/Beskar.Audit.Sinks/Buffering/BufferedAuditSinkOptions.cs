using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Sinks.Buffering;

/// <summary>
/// Configuration options for <see cref="BufferedAuditSink"/> background batching.
/// </summary>
public sealed class BufferedAuditSinkOptions
{
   /// <summary>Maximum number of queued audit records held in memory before applying <see cref="OverflowPolicy"/>.</summary>
   public int BoundedCapacity { get; set; } = 16_384;

   /// <summary>Maximum number of records dispatched per inner <c>WriteBatchAsync</c> call.</summary>
   public int MaxBatchSize { get; set; } = 128;

   /// <summary>Maximum delay before flushing a partial batch.</summary>
   public TimeSpan FlushInterval { get; set; } = TimeSpan.FromMilliseconds(250);

   /// <summary>Backpressure strategy applied when the bounded buffer reaches capacity.</summary>
   public AuditOverflowPolicy OverflowPolicy { get; set; } = AuditOverflowPolicy.Wait;

   /// <summary>Optional error callback invoked when flushing a batch to the inner sink fails.</summary>
   public Action<Exception>? OnFlushError { get; set; }

   /// <summary>Optional callback invoked with the batch size after each successful flush.</summary>
   public Action<int>? OnBatchFlushed { get; set; }

   /// <summary>Optional callback invoked when bounded buffer overflow drops records.</summary>
   public Action<int>? OnDropped { get; set; }
}
