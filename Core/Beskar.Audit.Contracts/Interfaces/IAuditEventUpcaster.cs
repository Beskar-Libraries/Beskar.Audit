namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Transforms a historical UTF-8 JSON audit payload from <see cref="FromVersion"/> to <see cref="ToVersion"/>.
/// </summary>
public interface IAuditEventUpcaster
{
   /// <summary>Event code this upcaster applies to.</summary>
   public string EventCode { get; }

   /// <summary>Source schema version accepted by this upcaster.</summary>
   public int FromVersion { get; }

   /// <summary>Target schema version produced by this upcaster.</summary>
   public int ToVersion { get; }

   /// <summary>Transforms a UTF-8 JSON payload from <see cref="FromVersion"/> to <see cref="ToVersion"/>.</summary>
   public ReadOnlyMemory<byte> Upcast(ReadOnlySpan<byte> utf8Json);
}
