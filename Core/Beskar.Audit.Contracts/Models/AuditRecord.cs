using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Persisted audit record using UTF-8 native payload storage with lazy string materialization.
/// </summary>
public sealed class AuditRecord
{
   private static readonly byte[] EmptyJsonObjectUtf8 = "{}"u8.ToArray();

   private byte[]? _payloadUtf8;
   private string? _payloadJson;
   private byte[]? _extraUtf8;
   private string? _extraJson;

   /// <summary>Unique time-ordered record identifier.</summary>
   public required AuditRecordId Id { get; init; }

   /// <summary>UTC timestamp at which the audited event occurred.</summary>
   public required DateTimeOffset OccurredAtUtc { get; init; }

   /// <summary>Stable machine-readable event code.</summary>
   public required string EventCode { get; init; }

   /// <summary>Event payload schema version.</summary>
   public required int EventVersion { get; init; }

   /// <summary>Logical event category.</summary>
   public required string Category { get; init; }

   /// <summary>Severity level of the event.</summary>
   public required AuditSeverity Severity { get; init; }

   /// <summary>Optional owning scope type (for example, <c>guild</c> or <c>tenant</c>).</summary>
   public string? ScopeType { get; init; }

   /// <summary>Optional owning scope identifier.</summary>
   public string? ScopeId { get; init; }

   /// <summary>Optional identifier of the actor who performed the action.</summary>
   public string? ActorId { get; init; }

   /// <summary>Optional identifier of the primary target entity.</summary>
   public string? TargetId { get; init; }

   /// <summary>Optional GDPR data subject identifier associated with protected personal data.</summary>
   public string? SubjectId { get; init; }

   /// <summary>Optional human-readable rendered message.</summary>
   public string? Message { get; init; }

   /// <summary>Normalized partition key derived from <see cref="ScopeType"/> and <see cref="ScopeId"/>.</summary>
   public AuditScopeKey ScopeKey => new(ScopeType, ScopeId);

   /// <summary>UTF-8 JSON payload bytes for zero-allocation sink serialization.</summary>
   public ReadOnlyMemory<byte> PayloadUtf8
   {
      get
      {
         var cached = Volatile.Read(ref _payloadUtf8);

         if (cached is { Length: > 0 })
         {
            return cached;
         }

         var json = Volatile.Read(ref _payloadJson);

         if (!string.IsNullOrEmpty(json))
         {
            var encoded = Encoding.UTF8.GetBytes(json);
            Volatile.Write(ref _payloadUtf8, encoded);
            return encoded;
         }

         return EmptyJsonObjectUtf8;
      }
      init => _payloadUtf8 = MaterializeBytes(value);
   }

   /// <summary>UTF-16 JSON payload string materialized lazily when accessed.</summary>
   public string PayloadJson
   {
      get
      {
         var cached = Volatile.Read(ref _payloadJson);

         if (cached is not null)
         {
            return cached;
         }

         var decoded = Encoding.UTF8.GetString(PayloadUtf8.Span);
         Volatile.Write(ref _payloadJson, decoded);
         return decoded;
      }
      init => _payloadJson = value;
   }

   /// <summary>UTF-8 JSON bytes for ad-hoc extra fields.</summary>
   public ReadOnlyMemory<byte> ExtraUtf8
   {
      get
      {
         var cached = Volatile.Read(ref _extraUtf8);

         if (cached is { Length: > 0 })
         {
            return cached;
         }

         var json = Volatile.Read(ref _extraJson);

         if (!string.IsNullOrEmpty(json))
         {
            var encoded = Encoding.UTF8.GetBytes(json);
            Volatile.Write(ref _extraUtf8, encoded);
            return encoded;
         }

         return ReadOnlyMemory<byte>.Empty;
      }
      init => _extraUtf8 = MaterializeBytes(value);
   }

   /// <summary>Optional UTF-16 JSON string for ad-hoc extra fields materialized lazily.</summary>
   public string? ExtraJson
   {
      get
      {
         var cached = Volatile.Read(ref _extraJson);

         if (cached is not null)
         {
            return cached;
         }

         var utf8 = Volatile.Read(ref _extraUtf8);

         if (utf8 is null || utf8.Length == 0)
         {
            return null;
         }

         var decoded = Encoding.UTF8.GetString(utf8);
         Volatile.Write(ref _extraJson, decoded);
         return decoded;
      }
      init => _extraJson = value;
   }

   /// <summary>Optional distributed tracing identifier.</summary>
   public string? TraceId { get; init; }

   /// <summary>Optional logical correlation identifier.</summary>
   public string? CorrelationId { get; init; }

   /// <summary>Optional grouped audit operation identifier.</summary>
   public AuditOperationId? OperationId { get; init; }

   /// <summary>Optional originating client IP address.</summary>
   public string? ClientIp { get; init; }

   /// <summary>Optional originating client user-agent string.</summary>
   public string? UserAgent { get; init; }

   /// <summary>Monotonic per-scope sequence number assigned when hash-chaining is active.</summary>
   public AuditSequenceNumber ScopeSequence { get; init; }

   /// <summary>Cryptographic hash of the preceding record in the scope's chain.</summary>
   public AuditHash PreviousHash { get; init; }

   /// <summary>Cryptographic hash sealing this audit record in its scope's chain.</summary>
   public AuditHash Hash { get; init; }

   /// <summary>
   /// Deserializes the strongly-typed payload without reflection, applying optional schema upcasting and personal-data unprotection.
   /// </summary>
   public bool TryReadPayload<TEvent>(
      out TEvent value,
      IAuditUpcasterPipeline? upcasters = null,
      IAuditPersonalDataProtector? protector = null)
      where TEvent : IAuditEvent<TEvent>
   {
      if (!string.Equals(EventCode, TEvent.EventCode, StringComparison.Ordinal))
      {
         value = default!;
         return false;
      }

      var utf8 = PayloadUtf8;

      if (upcasters is not null && EventVersion < TEvent.EventVersion)
      {
         utf8 = upcasters.Upcast(EventCode, EventVersion, TEvent.EventVersion, utf8);
      }

      return TEvent.TryReadPayloadJson(utf8.Span, out value, protector);
   }

   /// <summary>Reads a top-level scalar property value from <see cref="ExtraUtf8"/> without intermediate JSON document allocation.</summary>
   public bool TryGetExtraString(ReadOnlySpan<char> propertyName, out string? value)
   {
      value = null;
      var span = ExtraUtf8.Span;

      if (span.IsEmpty)
      {
         return false;
      }

      try
      {
         var reader = new Utf8JsonReader(span);

         if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
         {
            return false;
         }

         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
               break;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
               continue;
            }

            var isMatch = reader.ValueTextEquals(propertyName);

            if (!reader.Read())
            {
               break;
            }

            if (isMatch)
            {
               switch (reader.TokenType)
               {
                  case JsonTokenType.String:
                     value = reader.GetString();
                     return true;
                  case JsonTokenType.Null:
                     value = null;
                     return true;
                  case JsonTokenType.True:
                     value = "true";
                     return true;
                  case JsonTokenType.False:
                     value = "false";
                     return true;
                  case JsonTokenType.Number:
                     value = Encoding.UTF8.GetString(reader.ValueSpan);
                     return true;
                  default:
                     value = null;
                     return false;
               }
            }

            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
               reader.Skip();
            }
         }
      }
      catch (JsonException)
      {
         value = null;
         return false;
      }

      return false;
   }

   /// <summary>Creates a shallow copy stamped with tamper-evident chain sequence and digests.</summary>
   public AuditRecord WithChainStamp(
      AuditSequenceNumber scopeSequence,
      AuditHash previousHash,
      AuditHash hash)
   {
      var payloadUtf8 = Volatile.Read(ref _payloadUtf8);
      var payloadJson = Volatile.Read(ref _payloadJson);
      var extraUtf8 = Volatile.Read(ref _extraUtf8);
      var extraJson = Volatile.Read(ref _extraJson);

      return new()
      {
         Id = Id,
         OccurredAtUtc = OccurredAtUtc,
         EventCode = EventCode,
         EventVersion = EventVersion,
         Category = Category,
         Severity = Severity,
         ScopeType = ScopeType,
         ScopeId = ScopeId,
         ActorId = ActorId,
         TargetId = TargetId,
         SubjectId = SubjectId,
         Message = Message,
         _payloadUtf8 = payloadUtf8,
         _payloadJson = payloadJson,
         _extraUtf8 = extraUtf8,
         _extraJson = extraJson,
         TraceId = TraceId,
         CorrelationId = CorrelationId,
         OperationId = OperationId,
         ClientIp = ClientIp,
         UserAgent = UserAgent,
         ScopeSequence = scopeSequence,
         PreviousHash = previousHash,
         Hash = hash
      };
   }

   private static byte[]? MaterializeBytes(ReadOnlyMemory<byte> memory)
   {
      if (memory.IsEmpty)
      {
         return null;
      }

      if (MemoryMarshal.TryGetArray(memory, out var segment)
         && segment.Array is not null
         && segment.Offset == 0
         && segment.Count == segment.Array.Length)
      {
         return segment.Array;
      }

      return memory.ToArray();
   }
}
