namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class ImmediateTimer : ITimer
{
   private int _disposed;

   public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

   public bool Change(TimeSpan dueTime, TimeSpan period)
      => !IsDisposed;

   public void Dispose()
   {
      Interlocked.Exchange(ref _disposed, 1);
   }

   public ValueTask DisposeAsync()
   {
      Dispose();
      return ValueTask.CompletedTask;
   }
}
