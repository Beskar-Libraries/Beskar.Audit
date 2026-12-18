namespace Beskar.Audit.Context;

internal sealed class AuditAmbientScopeGuard(AuditAmbientScopeNode node) : IDisposable
{
   public void Dispose()
   {
      if (!node.TryMarkDisposed())
      {
         return;
      }

      AuditAmbientContext.UnwindDisposedScopes();
   }
}
