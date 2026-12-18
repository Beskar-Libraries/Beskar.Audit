using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Populates ambient request, actor, trace, or locale metadata into stack-allocated <see cref="AuditContextData"/>.
/// </summary>
public interface IAuditContextEnricher
{
   /// <summary>Enriches <paramref name="context"/> with ambient metadata prior to record creation.</summary>
   public void Enrich(ref AuditContextData context);
}
