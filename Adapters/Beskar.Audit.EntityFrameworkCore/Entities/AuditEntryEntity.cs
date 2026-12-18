using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.EntityFrameworkCore.Entities;

/// <summary>
/// Indexed relational entity storing Beskar.Audit records across EF Core providers (SQLite, PostgreSQL, SQL Server, MySQL).
/// </summary>
public sealed class AuditEntryEntity
{
   /// <summary>Primary key UUIDv7 record identifier.</summary>
   public Guid Id { get; set; }

   /// <summary>UTC timestamp stored as indexed 64-bit ticks for provider-agnostic keyset ordering.</summary>
   public long OccurredAtUtcTicks { get; set; }

   /// <summary>Monotonic per-scope hash-chain sequence number.</summary>
   public long ScopeSequence { get; set; }

   /// <summary>Stable machine-readable event code.</summary>
   public string EventCode { get; set; } = string.Empty;

   /// <summary>Payload schema version.</summary>
   public int EventVersion { get; set; }

   /// <summary>Logical event category.</summary>
   public string Category { get; set; } = string.Empty;

   /// <summary>Numeric <see cref="AuditSeverity"/> level.</summary>
   public byte Severity { get; set; }

   /// <summary>Optional owning scope type.</summary>
   public string? ScopeType { get; set; }

   /// <summary>Optional owning scope identifier.</summary>
   public string? ScopeId { get; set; }

   /// <summary>Optional actor identifier.</summary>
   public string? ActorId { get; set; }

   /// <summary>Optional target entity identifier.</summary>
   public string? TargetId { get; set; }

   /// <summary>Optional GDPR data subject identifier.</summary>
   public string? SubjectId { get; set; }

   /// <summary>Optional human-readable summary message.</summary>
   public string? Message { get; set; }

   /// <summary>Serialized JSON payload.</summary>
   public string PayloadJson { get; set; } = "{}";

   /// <summary>Optional serialized JSON extra fields.</summary>
   public string? ExtraJson { get; set; }

   /// <summary>Optional distributed trace identifier.</summary>
   public string? TraceId { get; set; }

   /// <summary>Optional correlation identifier.</summary>
   public string? CorrelationId { get; set; }

   /// <summary>Optional grouped audit operation identifier.</summary>
   public Guid? OperationId { get; set; }

   /// <summary>Optional originating client IP address.</summary>
   public string? ClientIp { get; set; }

   /// <summary>Optional originating client user-agent.</summary>
   public string? UserAgent { get; set; }

   /// <summary>Hexadecimal digest of the previous record in the scope chain.</summary>
   public string? PreviousHash { get; set; }

   /// <summary>Hexadecimal digest sealing this record in the scope chain.</summary>
   public string? Hash { get; set; }

   /// <summary>Maps a domain <see cref="AuditRecord"/> to a relational <see cref="AuditEntryEntity"/>.</summary>
   public static AuditEntryEntity FromRecord(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      return new AuditEntryEntity
      {
         Id = record.Id.Value,
         OccurredAtUtcTicks = record.OccurredAtUtc.UtcTicks,
         ScopeSequence = record.ScopeSequence.Value,
         EventCode = record.EventCode,
         EventVersion = record.EventVersion,
         Category = record.Category,
         Severity = (byte)record.Severity,
         ScopeType = record.ScopeType,
         ScopeId = record.ScopeId,
         ActorId = record.ActorId,
         TargetId = record.TargetId,
         SubjectId = record.SubjectId,
         Message = record.Message,
         PayloadJson = record.PayloadJson,
         ExtraJson = record.ExtraJson,
         TraceId = record.TraceId,
         CorrelationId = record.CorrelationId,
         OperationId = record.OperationId?.Value,
         ClientIp = record.ClientIp,
         UserAgent = record.UserAgent,
         PreviousHash = record.PreviousHash.IsEmpty ? null : record.PreviousHash.Value,
         Hash = record.Hash.IsEmpty ? null : record.Hash.Value
      };
   }

   /// <summary>Maps this relational entity back into an immutable <see cref="AuditRecord"/>.</summary>
   public AuditRecord ToRecord()
   {
      var rawSeverity = (AuditSeverity)Severity;
      var severity = rawSeverity.IsFastDefined() ? rawSeverity : AuditSeverity.Info;
      var previousHash = AuditHash.TryParse(PreviousHash, CultureInfo.InvariantCulture, out var parsedPrevious) ? parsedPrevious : AuditHash.Empty;
      var hash = AuditHash.TryParse(Hash, CultureInfo.InvariantCulture, out var parsedHash) ? parsedHash : AuditHash.Empty;

      return new AuditRecord
      {
         Id = new AuditRecordId(Id),
         OccurredAtUtc = new DateTimeOffset(OccurredAtUtcTicks, TimeSpan.Zero),
         ScopeSequence = new AuditSequenceNumber(ScopeSequence),
         EventCode = EventCode,
         EventVersion = EventVersion,
         Category = Category,
         Severity = severity,
         ScopeType = ScopeType,
         ScopeId = ScopeId,
         ActorId = ActorId,
         TargetId = TargetId,
         SubjectId = SubjectId,
         Message = Message,
         PayloadJson = PayloadJson,
         ExtraJson = ExtraJson,
         TraceId = TraceId,
         CorrelationId = CorrelationId,
         OperationId = OperationId.HasValue ? new AuditOperationId(OperationId.Value) : null,
         ClientIp = ClientIp,
         UserAgent = UserAgent,
         PreviousHash = previousHash,
         Hash = hash
      };
   }
}
