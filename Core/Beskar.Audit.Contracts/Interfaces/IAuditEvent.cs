using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Source-generated contract implemented by every strongly-typed <c>[AuditEvent]</c> type.
/// </summary>
public interface IAuditEvent<TSelf>
   where TSelf : IAuditEvent<TSelf>
{
   /// <summary>Stable machine-readable event code.</summary>
   public static abstract string EventCode { get; }

   /// <summary>Schema version of the serialized event payload.</summary>
   public static abstract int EventVersion { get; }

   /// <summary>Logical event category.</summary>
   public static abstract string EventCategory { get; }

   /// <summary>Default severity assigned when recording this event.</summary>
   public static abstract AuditSeverity DefaultSeverity { get; }

   /// <summary>Extracts routing, ownership, and identity metadata without reflection.</summary>
   public AuditEventMetadata ExtractMetadata();

   /// <summary>Extracts routing, ownership, and identity metadata applying <paramref name="redactor"/> to any protected role properties.</summary>
   public AuditEventMetadata ExtractMetadata(IAuditRedactor redactor)
      => ExtractMetadata();

   /// <summary>Writes the event payload directly as UTF-8 JSON with compile-time redaction and personal-data protection.</summary>
   public void WritePayloadJson(
      Utf8JsonWriter writer,
      IAuditRedactor redactor,
      IAuditPersonalDataProtector? protector = null);

   /// <summary>Formats the default human-readable message for this event.</summary>
   public string? FormatMessage(IAuditRedactor redactor);

   /// <summary>Formats a localized message using BCP-47 fallback without reflection.</summary>
   public string? FormatMessage(
      string? language,
      IAuditRedactor redactor,
      bool isPersistedRead = false,
      bool revealPersonalData = false)
      => FormatMessage(redactor);

   /// <summary>Deserializes a UTF-8 JSON payload into a strongly-typed event instance without reflection.</summary>
   public static abstract bool TryReadPayloadJson(
      ReadOnlySpan<byte> utf8Json,
      out TSelf value,
      IAuditPersonalDataProtector? protector = null);
}
