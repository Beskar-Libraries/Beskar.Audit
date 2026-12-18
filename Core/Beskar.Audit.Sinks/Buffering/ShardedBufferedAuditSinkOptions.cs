using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Sinks.Buffering;

/// <summary>
/// Configuration options for multi-core <see cref="ShardedBufferedAuditSink"/> partitioning and optional per-shard hash chaining.
/// </summary>
public sealed class ShardedBufferedAuditSinkOptions
{
   /// <summary>Number of independent shard channels and background workers (defaults to processor count clamped to 2..16).</summary>
   public int ShardCount { get; set; } = Math.Clamp(Environment.ProcessorCount, 2, 16);

   /// <summary>Bounded queue capacity per shard channel.</summary>
   public int BoundedCapacityPerShard { get; set; } = 8_192;

   /// <summary>Maximum number of records flushed per inner <c>WriteBatchAsync</c> call per shard.</summary>
   public int MaxBatchSize { get; set; } = 512;

   /// <summary>Maximum delay before a shard flushes a partial batch.</summary>
   public TimeSpan FlushInterval { get; set; } = TimeSpan.FromMilliseconds(100);

   /// <summary>Backpressure strategy applied when a shard channel reaches capacity.</summary>
   public AuditOverflowPolicy OverflowPolicy { get; set; } = AuditOverflowPolicy.Wait;

   /// <summary>
   /// When <c>true</c>, each shard worker computes per-scope tamper-evident hash chains lock-free across cores
   /// using the injected <see cref="IAuditHasher"/>.
   /// </summary>
   public bool AssignHashChainPerShard { get; set; }

   /// <summary>Optional error callback receiving the flush exception and shard index.</summary>
   public Action<Exception, int>? OnFlushError { get; set; }

   /// <summary>Optional callback invoked with batch size after each shard flush.</summary>
   public Action<int>? OnBatchFlushed { get; set; }

   /// <summary>Optional callback invoked when bounded buffer overflow drops records.</summary>
   public Action<int>? OnDropped { get; set; }
}
