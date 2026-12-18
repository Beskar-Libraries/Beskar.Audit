using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Upcasting;

/// <summary>
/// Delegate-backed <see cref="IAuditEventUpcaster"/> transforming a single event schema version step.
/// </summary>
public sealed class DelegateAuditEventUpcaster : IAuditEventUpcaster
{
   private readonly AuditUpcasterTransform _transform;

   /// <inheritdoc />
   public string EventCode { get; }

   /// <inheritdoc />
   public int FromVersion { get; }

   /// <inheritdoc />
   public int ToVersion { get; }

   /// <summary>Creates a delegate-backed upcaster from <paramref name="fromVersion"/> to <paramref name="toVersion"/>.</summary>
   public DelegateAuditEventUpcaster(
      string eventCode,
      int fromVersion,
      int toVersion,
      AuditUpcasterTransform transform)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(eventCode);
      ArgumentNullException.ThrowIfNull(transform);

      if (toVersion <= fromVersion)
      {
         throw new ArgumentException("ToVersion must be strictly greater than FromVersion.", nameof(toVersion));
      }

      EventCode = eventCode;
      FromVersion = fromVersion;
      ToVersion = toVersion;
      _transform = transform;
   }

   /// <inheritdoc />
   public ReadOnlyMemory<byte> Upcast(ReadOnlySpan<byte> utf8Json)
      => _transform(utf8Json);
}
