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
   private static readonly ReadOnlyMemory<byte> EmptyJsonObjectUtf8 = "{}"u8.ToArray();

   private ReadOnlyMemory<byte> _payloadUtf8;
   private string? _payloadJson;
   private ReadOnlyMemory<byte> _extraUtf8;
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
         if (!_payloadUtf8.IsEmpty)
         {
            return _payloadUtf8;
         }

         if (!string.IsNullOrEmpty(_payloadJson))
         {
            _payloadUtf8 = Encoding.UTF8.GetBytes(_payloadJson);
            return _payloadUtf8;
         }

         return EmptyJsonObjectUtf8;
      }
      init => _payloadUtf8 = value;
   }

   /// <summary>UTF-16 JSON payload string materialized lazily when accessed.</summary>
   public string PayloadJson
   {
      get => _payloadJson ??= Encoding.UTF8.GetString(PayloadUtf8.Span);
      init => _payloadJson = value;
   }

   /// <summary>UTF-8 JSON bytes for ad-hoc extra fields.</summary>
   public ReadOnlyMemory<byte> ExtraUtf8
   {
      get
      {
         if (!_extraUtf8.IsEmpty)
         {
            return _extraUtf8;
         }

         if (!string.IsNullOrEmpty(_extraJson))
         {
            _extraUtf8 = Encoding.UTF8.GetBytes(_extraJson);
            return _extraUtf8;
         }

         return ReadOnlyMemory<byte>.Empty;
      }
      init => _extraUtf8 = value;
   }

   /// <summary>Optional UTF-16 JSON string for ad-hoc extra fields materialized lazily.</summary>
   public string? ExtraJson
   {
      get
      {
         if (_extraJson is not null)
         {
            return _extraJson;
         }

         if (_extraUtf8.IsEmpty)
         {
            return null;
         }

         return _extraJson = Encoding.UTF8.GetString(_extraUtf8.Span);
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
            value = reader.TokenType switch
            {
               JsonTokenType.String => reader.GetString(),
               JsonTokenType.Null => null,
               JsonTokenType.True => "true",
               JsonTokenType.False => "false",
               JsonTokenType.Number => Encoding.UTF8.GetString(reader.ValueSpan),
               _ => null
            };
            return true;
         }

         if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
         {
            reader.Skip();
         }
      }

      return false;
   }

   /// <summary>Creates a shallow copy stamped with tamper-evident chain sequence and digests.</summary>
   public AuditRecord WithChainStamp(
      AuditSequenceNumber scopeSequence,
      AuditHash previousHash,
      AuditHash hash)
      => new()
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
         PayloadUtf8 = _payloadUtf8,
         PayloadJson = _payloadJson!,
         ExtraUtf8 = _extraUtf8,
         ExtraJson = _extraJson,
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
