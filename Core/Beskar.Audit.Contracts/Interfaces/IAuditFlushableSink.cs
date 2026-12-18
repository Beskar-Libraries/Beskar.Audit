namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Audit sink capable of explicitly flushing buffered or pending records to its underlying storage.
/// </summary>
public interface IAuditFlushableSink : IAuditSink
{
   /// <summary>Flushes all buffered audit records to the underlying destination.</summary>
   public ValueTask FlushAsync(CancellationToken ct = default);
}
