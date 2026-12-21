using System.Threading.Channels;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Buffering;

internal sealed class AuditShardState(
   int index,
   IAuditSink sink,
   Channel<AuditRecord> channel,
   bool trackChains)
{
   public int Index { get; } = index;

   public IAuditSink Sink { get; } = sink;

   public Channel<AuditRecord> Channel { get; } = channel;

   public Dictionary<AuditScopeKey, AuditChainHead>? ChainHeads { get; } = trackChains ? [] : null;

   public Lock FlushGate { get; } = new();

   public CancellationTokenSource WakeCts { get; set; } = new();

   public bool WakeCtsDisposed { get; set; }

   public TaskCompletionSource ProgressSignal { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

   public long EnqueuedCount;

   public long ProcessedCount;

   public long FlushRequestedTarget;

   public bool Completing;

   public Task WorkerTask { get; set; } = Task.CompletedTask;
}
