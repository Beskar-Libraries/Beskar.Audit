using System.Globalization;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.EntityFrameworkCore.Interceptors;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class EncapsulatedTrackedEntity : IAuditTrackedEntity
{
   public int Id { get; set; }

   public string TenantId { get; set; } = string.Empty;

   public string Slug { get; set; } = string.Empty;

   [AuditPersonalData]
   public string OwnerEmail { get; set; } = string.Empty;

   [AuditRedact(AuditRedactionMode.Full)]
   private string SecretToken { get; set; } = string.Empty;

   [AuditIgnore]
   private string InternalNote { get; set; } = string.Empty;

   public void SetSecrets(string secretToken, string internalNote)
   {
      SecretToken = secretToken;
      InternalNote = internalNote;
   }

   public string AuditScopeType => "tenant";

   public string AuditScopeId => TenantId;

   public string AuditTargetId => Id.ToString(CultureInfo.InvariantCulture);

   public string? AuditSubjectId => "subject-" + TenantId;
}
