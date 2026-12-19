namespace Beskar.Audit.Mqtt.Tests.Helpers;

internal sealed class TrackedAsyncDisposable(string label) : IAsyncDisposable
{
   private int _disposeCount;

   public string Label { get; } = label;

   public int DisposeCount => Volatile.Read(ref _disposeCount);

   public bool IsDisposed => DisposeCount > 0;

   public ValueTask DisposeAsync()
   {
      Interlocked.Increment(ref _disposeCount);

      return ValueTask.CompletedTask;
   }
}
