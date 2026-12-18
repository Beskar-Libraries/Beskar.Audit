using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Mqtt.Benchmarks;

internal sealed class CountingBenchmarkSink : IAuditSink
{
   private long _count;
   private long _target;
   private TaskCompletionSource? _tcs;
   private readonly Lock _lock = new();

   public Task ArmWaitAsync(long expectedCount)
   {
      using (_lock.EnterScope())
      {
         _count = 0;
         _target = expectedCount;
         _tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

         return _tcs.Task;
      }
   }

   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      Increment(1);
      return ValueTask.CompletedTask;
   }

   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      Increment(records.Count);
      return ValueTask.CompletedTask;
   }

   private void Increment(int delta)
   {
      TaskCompletionSource? completed = null;

      using (_lock.EnterScope())
      {
         _count += delta;

         if (_tcs is not null && _count >= _target)
         {
            completed = _tcs;
            _tcs = null;
         }
      }

      completed?.TrySetResult();
   }
}
