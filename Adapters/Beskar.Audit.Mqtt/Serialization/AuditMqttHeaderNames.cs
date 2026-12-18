namespace Beskar.Audit.Mqtt.Serialization;

/// <summary>
/// Canonical MIME content types and MQTT 5.0 user-property header names used by <c>Beskar.Audit.Mqtt</c>.
/// </summary>
public static class AuditMqttHeaderNames
{
   /// <summary>Content type for single JSON audit record payloads.</summary>
   public const string JsonContentType = "application/json";

   /// <summary>Content type for newline-delimited JSON (NDJSON) audit batch payloads.</summary>
   public const string NdjsonContentType = "application/x-ndjson";

   /// <summary>Default MQTT 5.0 user-property name carrying the HMAC-SHA256 payload signature.</summary>
   public const string DefaultSignatureHeader = "x-beskar-signature";

   /// <summary>UTF-8 content type bytes for single JSON audit records.</summary>
   public static ReadOnlyMemory<byte> JsonContentTypeUtf8 { get; } = "application/json"u8.ToArray();

   /// <summary>UTF-8 content type bytes for NDJSON batch payloads.</summary>
   public static ReadOnlyMemory<byte> NdjsonContentTypeUtf8 { get; } = "application/x-ndjson"u8.ToArray();

   /// <summary>UTF-8 user-property key for <c>AuditRecord.Id</c>.</summary>
   public static ReadOnlySpan<byte> AuditId => "audit.id"u8;

   /// <summary>UTF-8 user-property key for <c>AuditRecord.EventCode</c>.</summary>
   public static ReadOnlySpan<byte> EventCode => "audit.code"u8;

   /// <summary>UTF-8 user-property key for <c>AuditRecord.Severity</c>.</summary>
   public static ReadOnlySpan<byte> Severity => "audit.severity"u8;

   /// <summary>UTF-8 user-property key for <c>AuditRecord.Category</c>.</summary>
   public static ReadOnlySpan<byte> Category => "audit.category"u8;

   /// <summary>UTF-8 user-property key for <c>AuditRecord.ScopeKey</c>.</summary>
   public static ReadOnlySpan<byte> Scope => "audit.scope"u8;

   /// <summary>UTF-8 user-property key for <c>AuditRecord.TraceId</c>.</summary>
   public static ReadOnlySpan<byte> TraceId => "audit.trace_id"u8;

   /// <summary>UTF-8 user-property key for the record count inside an NDJSON batch message.</summary>
   public static ReadOnlySpan<byte> BatchCount => "audit.batch_count"u8;
}
