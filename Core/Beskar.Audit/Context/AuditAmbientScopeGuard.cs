namespace Beskar.Audit.Context;

internal sealed class AuditAmbientScopeGuard(AuditAmbientScopeNode? previous) : IDisposable
{
   private int _disposed;

   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      AuditAmbientContext.Restore(previous);
   }
}
