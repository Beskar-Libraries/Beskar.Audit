namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class ManualTimerTimeProvider(DateTimeOffset? initialUtc = null) : TimeProvider
{
   private readonly Lock _lock = new();
   private readonly List<ManualTimer> _timers = [];
   private readonly List<TimeSpan> _recordedDelays = [];
   private readonly List<(int TargetCount, TaskCompletionSource Signal)> _waiters = [];

   private DateTimeOffset _utcNow = initialUtc ?? new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
   private long _nextOrder;

   public IReadOnlyList<TimeSpan> RecordedDelays
   {
      get
      {
         using (_lock.EnterScope())
         {
            return [.. _recordedDelays];
         }
      }
   }

   public int ActiveTimerCount
   {
      get
      {
         using (_lock.EnterScope())
         {
            var active = 0;

            for (var i = 0; i < _timers.Count; i++)
            {
               if (!_timers[i].IsDisposed && _timers[i].DueTimeUtc.HasValue)
               {
                  active++;
               }
            }

            return active;
         }
      }
   }

   public override DateTimeOffset GetUtcNow()
   {
      using (_lock.EnterScope())
      {
         return _utcNow;
      }
   }

   public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
   {
      ArgumentNullException.ThrowIfNull(callback);

      var timer = new ManualTimer(this, callback, state);

      using (_lock.EnterScope())
      {
         _timers.Add(timer);
      }

      timer.Change(dueTime, period);
      return timer;
   }

   public Task WaitForRecordedDelayCountAsync(int expectedCount, CancellationToken ct = default)
   {
      TaskCompletionSource signal;

      using (_lock.EnterScope())
      {
         if (_recordedDelays.Count >= expectedCount)
         {
            return Task.CompletedTask;
         }

         signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
         _waiters.Add((expectedCount, signal));
      }

      return signal.Task.WaitAsync(ct);
   }

   public void Advance(TimeSpan delta)
   {
      if (delta < TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(delta), delta, "Delta must be non-negative.");
      }

      DateTimeOffset targetUtc;

      using (_lock.EnterScope())
      {
         _utcNow = _utcNow.Add(delta);
         targetUtc = _utcNow;
      }

      FireDueTimers(targetUtc);
   }

   private bool ChangeTimer(ManualTimer timer, TimeSpan dueTime, TimeSpan period)
   {
      List<TaskCompletionSource>? toSignal = null;
      var fireImmediately = false;

      using (_lock.EnterScope())
      {
         if (timer.IsDisposed)
         {
            return false;
         }

         timer.Period = period;

         if (dueTime == Timeout.InfiniteTimeSpan)
         {
            timer.DueTimeUtc = null;
            return true;
         }

         if (dueTime < TimeSpan.Zero)
         {
            throw new ArgumentOutOfRangeException(nameof(dueTime), dueTime, "Due time must be non-negative or infinite.");
         }

         _recordedDelays.Add(dueTime);
         timer.Order = ++_nextOrder;

         if (dueTime == TimeSpan.Zero)
         {
            timer.DueTimeUtc = period == Timeout.InfiniteTimeSpan || period <= TimeSpan.Zero
               ? null
               : _utcNow.Add(period);
            fireImmediately = true;
         }
         else
         {
            timer.DueTimeUtc = _utcNow.Add(dueTime);
         }

         var currentCount = _recordedDelays.Count;

         for (var i = _waiters.Count - 1; i >= 0; i--)
         {
            if (currentCount >= _waiters[i].TargetCount)
            {
               toSignal ??= [];
               toSignal.Add(_waiters[i].Signal);
               _waiters.RemoveAt(i);
            }
         }
      }

      if (toSignal is not null)
      {
         for (var i = 0; i < toSignal.Count; i++)
         {
            toSignal[i].TrySetResult();
         }
      }

      if (fireImmediately)
      {
         timer.Invoke();
      }

      return true;
   }

   private void DisposeTimer(ManualTimer timer)
   {
      using (_lock.EnterScope())
      {
         timer.IsDisposed = true;
         timer.DueTimeUtc = null;
         _timers.Remove(timer);
      }
   }

   private void FireDueTimers(DateTimeOffset currentUtc)
   {
      while (true)
      {
         ManualTimer? next = null;

         using (_lock.EnterScope())
         {
            for (var i = 0; i < _timers.Count; i++)
            {
               var candidate = _timers[i];

               if (candidate.IsDisposed || !candidate.DueTimeUtc.HasValue)
               {
                  continue;
               }

               if (candidate.DueTimeUtc.Value > currentUtc)
               {
                  continue;
               }

               if (next is null
                  || candidate.DueTimeUtc.Value < next.DueTimeUtc!.Value
                  || (candidate.DueTimeUtc.Value == next.DueTimeUtc.Value && candidate.Order < next.Order))
               {
                  next = candidate;
               }
            }

            if (next is null)
            {
               return;
            }

            if (next.Period != Timeout.InfiniteTimeSpan && next.Period > TimeSpan.Zero)
            {
               next.DueTimeUtc = next.DueTimeUtc!.Value.Add(next.Period);
            }
            else
            {
               next.DueTimeUtc = null;
            }
         }

         next.Invoke();
      }
   }

   private sealed class ManualTimer(
      ManualTimerTimeProvider owner,
      TimerCallback callback,
      object? state) : ITimer
   {
      public DateTimeOffset? DueTimeUtc { get; set; }

      public TimeSpan Period { get; set; } = Timeout.InfiniteTimeSpan;

      public long Order { get; set; }

      public bool IsDisposed { get; set; }

      public bool Change(TimeSpan dueTime, TimeSpan period)
         => owner.ChangeTimer(this, dueTime, period);

      public void Invoke()
         => callback(state);

      public void Dispose()
         => owner.DisposeTimer(this);

      public ValueTask DisposeAsync()
      {
         owner.DisposeTimer(this);
         return ValueTask.CompletedTask;
      }
   }
}
