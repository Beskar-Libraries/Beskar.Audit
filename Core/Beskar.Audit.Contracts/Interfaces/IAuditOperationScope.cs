using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Grouped audit operation scope correlating nested audit entries under a shared operation tree.
/// </summary>
public interface IAuditOperationScope : IAsyncDisposable
{
   /// <summary>Unique identifier of this operation scope.</summary>
   public AuditOperationId OperationId { get; }

   /// <summary>Optional enclosing parent operation identifier when nested.</summary>
   public AuditOperationId? ParentOperationId { get; }

   /// <summary>Descriptive operation name.</summary>
   public string OperationName { get; }

   /// <summary>Owning scope key for this operation.</summary>
   public AuditScopeKey Scope { get; }

   /// <summary>Current or final execution status of the operation.</summary>
   public AuditOperationStatus Status { get; }

   /// <summary>Total number of child audit events recorded inside this scope.</summary>
   public int ChildEventCount { get; }

   /// <summary>Parent summary audit record emitted upon completion, if already completed.</summary>
   public AuditRecord? SummaryRecord { get; }

   /// <summary>Attaches a key-value detail entry to the operation's completion summary.</summary>
   public IAuditOperationScope AddDetail(string key, string? value);

   /// <summary>Marks this operation as failed with an optional failure reason.</summary>
   public void MarkFailed(string? reason = null);

   /// <summary>Marks this operation as cancelled.</summary>
   public void MarkCancelled();

   /// <summary>Completes the operation and emits its parent summary record.</summary>
   public ValueTask<AuditOperationSummary> CompleteAsync(CancellationToken ct = default);
}
