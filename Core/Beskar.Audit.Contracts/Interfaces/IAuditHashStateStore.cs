using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Tracks the latest tamper-evident sequence number and digest head per audit scope.
/// </summary>
public interface IAuditHashStateStore
{
   /// <summary>Retrieves the current chain head for <paramref name="scope"/>, or <c>null</c> if none has been recorded.</summary>
   public AuditChainHead? GetHead(AuditScopeKey scope);

   /// <summary>Updates the stored chain head for <paramref name="scope"/>.</summary>
   public void SetHead(AuditScopeKey scope, AuditChainHead head);
}
