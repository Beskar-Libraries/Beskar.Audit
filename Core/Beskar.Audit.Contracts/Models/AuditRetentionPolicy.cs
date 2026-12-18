using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Configurable retention TTLs by severity and category, with legal-hold preservation per scope.
/// </summary>
public sealed class AuditRetentionPolicy
{
   /// <summary>Fallback retention duration when no severity or category override applies.</summary>
   public TimeSpan DefaultRetention { get; set; } = TimeSpan.FromDays(365);

   /// <summary>Retention durations keyed by event severity.</summary>
   public Dictionary<AuditSeverity, TimeSpan> SeverityRetention { get; } = new()
   {
      [AuditSeverity.Trace] = TimeSpan.FromDays(30),
      [AuditSeverity.Info] = TimeSpan.FromDays(365),
      [AuditSeverity.Notice] = TimeSpan.FromDays(365),
      [AuditSeverity.Warning] = TimeSpan.FromDays(365 * 2),
      [AuditSeverity.Critical] = TimeSpan.FromDays(365 * 5),
      [AuditSeverity.Security] = TimeSpan.FromDays(365 * 7)
   };

   /// <summary>Optional retention duration overrides keyed by case-insensitive category name.</summary>
   public Dictionary<string, TimeSpan> CategoryRetention { get; } = new(StringComparer.OrdinalIgnoreCase);

   /// <summary>Scopes under active legal hold whose records must never be purged.</summary>
   public HashSet<AuditScopeKey> LegalHoldScopes { get; } = [];

   /// <summary>Places a legal hold on the specified scope, preventing retention purging.</summary>
   public AuditRetentionPolicy PlaceLegalHold(AuditScopeKey scope)
   {
      LegalHoldScopes.Add(scope);
      return this;
   }

   /// <summary>Releases an active legal hold on the specified scope.</summary>
   public AuditRetentionPolicy ReleaseLegalHold(AuditScopeKey scope)
   {
      LegalHoldScopes.Remove(scope);
      return this;
   }

   /// <summary>Returns whether the specified scope is currently under legal hold.</summary>
   public bool IsUnderLegalHold(AuditScopeKey scope)
      => LegalHoldScopes.Count > 0 && LegalHoldScopes.Contains(scope);

   /// <summary>Resolves the effective retention duration for a severity and optional category.</summary>
   public TimeSpan ResolveRetention(AuditSeverity severity, string? category)
   {
      if (!string.IsNullOrEmpty(category) && CategoryRetention.TryGetValue(category, out var categoryTtl))
      {
         return categoryTtl;
      }

      if (SeverityRetention.TryGetValue(severity, out var severityTtl))
      {
         return severityTtl;
      }

      return DefaultRetention;
   }

   /// <summary>Determines whether <paramref name="record"/> is eligible for purging at <paramref name="nowUtc"/>.</summary>
   public bool IsExpired(AuditRecord record, DateTimeOffset nowUtc)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (IsUnderLegalHold(record.ScopeKey))
      {
         return false;
      }

      var ttl = ResolveRetention(record.Severity, record.Category);
      return ttl > TimeSpan.Zero && (nowUtc - record.OccurredAtUtc) > ttl;
   }
}
