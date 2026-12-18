namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Chains registered <see cref="IAuditEventUpcaster"/> steps to evolve historical payloads to the current schema version.
/// </summary>
public interface IAuditUpcasterPipeline
{
   /// <summary>Upcasts <paramref name="utf8Json"/> for <paramref name="eventCode"/> from <paramref name="currentVersion"/> toward <paramref name="targetVersion"/>.</summary>
   public ReadOnlyMemory<byte> Upcast(
      string eventCode,
      int currentVersion,
      int targetVersion,
      ReadOnlyMemory<byte> utf8Json);
}
