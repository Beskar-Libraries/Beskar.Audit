namespace Beskar.Audit.Sinks.Tests.Helpers;

public sealed class DelegateHttpMessageHandler(
   Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> sendAsync) : HttpMessageHandler
{
   private int _disposeCount;

   public bool IsDisposed => Volatile.Read(ref _disposeCount) > 0;

   public int DisposeCount => Volatile.Read(ref _disposeCount);

   protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
      => sendAsync(request, cancellationToken);

   protected override void Dispose(bool disposing)
   {
      if (disposing)
      {
         Interlocked.Increment(ref _disposeCount);
      }

      base.Dispose(disposing);
   }
}
