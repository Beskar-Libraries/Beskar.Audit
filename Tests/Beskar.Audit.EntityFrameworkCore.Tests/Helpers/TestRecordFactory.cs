using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public static class TestRecordFactory
{
   public static AuditRecord Create(
      DateTimeOffset occurredAtUtc,
      string eventCode = "guild.event",
      string category = "guild",
      AuditSeverity severity = AuditSeverity.Info,
      string? scopeType = "guild",
      string? scopeId = "g-1",
      string? actorId = "u-1",
      string? targetId = "t-1",
      string? subjectId = null,
      string? message = null,
      string payloadJson = "{}",
      string? extraJson = null,
      string? traceId = null,
      string? correlationId = null,
      AuditOperationId? operationId = null,
      string? clientIp = null,
      string? userAgent = null,
      AuditSequenceNumber scopeSequence = default,
      AuditHash previousHash = default,
      AuditHash hash = default)
      => new()
      {
         Id = AuditRecordId.NewId(occurredAtUtc),
         OccurredAtUtc = occurredAtUtc,
         EventCode = eventCode,
         EventVersion = 1,
         Category = category,
         Severity = severity,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         SubjectId = subjectId,
         Message = message,
         PayloadJson = payloadJson,
         ExtraJson = extraJson,
         TraceId = traceId,
         CorrelationId = correlationId,
         OperationId = operationId,
         ClientIp = clientIp,
         UserAgent = userAgent,
         ScopeSequence = scopeSequence,
         PreviousHash = previousHash,
         Hash = hash
      };
}
