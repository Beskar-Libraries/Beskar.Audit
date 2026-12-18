using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class ScriptedAuditSink : IAuditFlushableSink
{
   private readonly Lock _lock = new();
   private readonly List<AuditRecord> _written = [];
   private readonly List<int> _batchSizes = [];

   private int _failuresRemaining;
   private int _flushCount;
   private TaskCompletionSource? _gate;
   private TaskCompletionSource? _firstWriteEntered;

   public bool AlwaysFail { get; set; }

   public int FlushCount => Volatile.Read(ref _flushCount);

   public IReadOnlyList<AuditRecord> Snapshot()
   {
      using (_lock.EnterScope())
      {
         return [.. _written];
      }
   }

   public IReadOnlyList<int> BatchSizesSnapshot()
   {
      using (_lock.EnterScope())
      {
         return [.. _batchSizes];
      }
   }

   public void FailNextWrites(int count)
      => Interlocked.Exchange(ref _failuresRemaining, count);

   public Task EnableWriteGate()
   {
      using (_lock.EnterScope())
      {
         _gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
         _firstWriteEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
         return _firstWriteEntered.Task;
      }
   }

   public void ReleaseWriteGate()
   {
      TaskCompletionSource? gate;

      using (_lock.EnterScope())
      {
         gate = _gate;
         _gate = null;
      }

      gate?.TrySetResult();
   }

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      await WaitGateIfEnabledAsync(ct).ConfigureAwait(false);
      ThrowIfConfigured();

      using (_lock.EnterScope())
      {
         _written.Add(record);
      }
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      await WaitGateIfEnabledAsync(ct).ConfigureAwait(false);
      ThrowIfConfigured();

      using (_lock.EnterScope())
      {
         for (var i = 0; i < records.Count; i++)
         {
            _written.Add(records[i]);
         }

         _batchSizes.Add(records.Count);
      }
   }

   public ValueTask FlushAsync(CancellationToken ct = default)
   {
      Interlocked.Increment(ref _flushCount);
      return ValueTask.CompletedTask;
   }

   private async ValueTask WaitGateIfEnabledAsync(CancellationToken ct)
   {
      Task? gateTask;
      TaskCompletionSource? entered;

      using (_lock.EnterScope())
      {
         gateTask = _gate?.Task;
         entered = _firstWriteEntered;
      }

      entered?.TrySetResult();

      if (gateTask is not null)
      {
         await gateTask.WaitAsync(ct).ConfigureAwait(false);
      }
   }

   private void ThrowIfConfigured()
   {
      if (AlwaysFail)
      {
         throw new IOException("Scripted permanent sink failure.");
      }

      while (true)
      {
         var current = Volatile.Read(ref _failuresRemaining);

         if (current <= 0)
         {
            return;
         }

         if (Interlocked.CompareExchange(ref _failuresRemaining, current - 1, current) == current)
         {
            throw new IOException("Scripted transient sink failure.");
         }
      }
   }
}
