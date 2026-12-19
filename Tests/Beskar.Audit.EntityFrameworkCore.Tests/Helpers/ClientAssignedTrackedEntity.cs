using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class ClientAssignedTrackedEntity : IAuditTrackedEntity
{
   public string Id { get; set; } = string.Empty;

   public string ScopeName { get; set; } = string.Empty;

   public string Slug { get; set; } = string.Empty;

   public string Title { get; set; } = string.Empty;

   [AuditRedact(AuditRedactionMode.Remove)]
   public string? RemovedSecret { get; set; }

   [AuditRedact(AuditRedactionMode.Full, Mask = "[MASKED]")]
   public string? CustomMaskedSecret { get; set; }

   [AuditHash]
   public string? HashedToken { get; set; }

   [AuditPersonalData]
   public string? PersonalEmail { get; set; }

   public byte[]? BinaryPayload { get; set; }

   public double? MetricDouble { get; set; }

   public float? MetricFloat { get; set; }

   public string? NullableNote { get; set; }

   public bool IsDeleted { get; set; }

   public DateTimeOffset? DeletedAtUtc { get; set; }

   public string AuditScopeType => "client";

   public string AuditScopeId => ScopeName;

   public string AuditTargetId => Id;

   public string? AuditSubjectId => "subject-" + Id;

   public string? AuditCategory => "clients";
}
