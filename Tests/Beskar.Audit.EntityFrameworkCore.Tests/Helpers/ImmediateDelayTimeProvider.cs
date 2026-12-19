namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class ImmediateDelayTimeProvider(DateTimeOffset? initialUtc = null) : TimeProvider
{
   private DateTimeOffset _utcNow = initialUtc ?? new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);

   public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
   {
      var timer = new ImmediateTimer();

      if (dueTime != Timeout.InfiniteTimeSpan)
      {
         ThreadPool.QueueUserWorkItem(
            static tuple =>
            {
               if (!tuple.Timer.IsDisposed)
               {
                  tuple.Callback(tuple.State);
               }
            },
            (Timer: timer, Callback: callback, State: state),
            preferLocal: false);
      }

      return timer;
   }
}
