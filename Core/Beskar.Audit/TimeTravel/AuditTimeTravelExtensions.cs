using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.TimeTravel;

/// <summary>
/// Extension members exposing point-in-time state reconstruction and field history on <see cref="IAuditReader"/>.
/// </summary>
public static class AuditTimeTravelExtensions
{
   extension(IAuditReader reader)
   {
      /// <summary>Reconstructs an entity's state at <paramref name="asOfUtc"/> by replaying chronological audit deltas.</summary>
      public ValueTask<AuditStateSnapshot> ReconstructStateAtAsync(
         AuditScopeKey scope,
         string targetId,
         DateTimeOffset asOfUtc,
         IReadOnlyList<string>? eventCodes = null,
         IAuditPersonalDataProtector? protector = null,
         CancellationToken ct = default)
         => AuditTimeTravel.ReconstructStateAtAsync(reader, scope, targetId, asOfUtc, eventCodes, protector, ct);

      /// <summary>Compares an entity's reconstructed state between <paramref name="fromUtc"/> and <paramref name="toUtc"/>.</summary>
      public ValueTask<AuditStateDelta> CompareStatesAsync(
         AuditScopeKey scope,
         string targetId,
         DateTimeOffset fromUtc,
         DateTimeOffset toUtc,
         IReadOnlyList<string>? eventCodes = null,
         IAuditPersonalDataProtector? protector = null,
         CancellationToken ct = default)
         => AuditTimeTravel.CompareStatesAsync(reader, scope, targetId, fromUtc, toUtc, eventCodes, protector, ct);

      /// <summary>Returns the chronological mutation history of <paramref name="fieldName"/> on <paramref name="targetId"/>.</summary>
      public ValueTask<IReadOnlyList<AuditFieldChangePoint>> GetFieldHistoryAsync(
         AuditScopeKey scope,
         string targetId,
         string fieldName,
         DateTimeOffset? fromUtc = null,
         DateTimeOffset? toUtc = null,
         IAuditPersonalDataProtector? protector = null,
         CancellationToken ct = default)
         => AuditTimeTravel.GetFieldHistoryAsync(reader, scope, targetId, fieldName, fromUtc, toUtc, protector, ct);
   }
}
