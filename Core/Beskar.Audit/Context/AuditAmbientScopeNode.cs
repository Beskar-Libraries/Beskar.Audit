using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Context;

internal sealed class AuditAmbientScopeNode(AuditContextData data, AuditAmbientScopeNode? parent)
{
   private int _disposed;

   public AuditContextData Data { get; } = data;

   public AuditAmbientScopeNode? Parent { get; } = parent;

   public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

   public bool TryMarkDisposed()
      => Interlocked.Exchange(ref _disposed, 1) == 0;
}
