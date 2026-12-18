using Beskar.Audit.EntityFrameworkCore.Entities;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal sealed class EfCorePendingAuditBatch
{
   public List<AuditEntryEntity> StagedEntries { get; } = [];

   public List<AuditOutboxEntity> StagedOutbox { get; } = [];

   public Dictionary<string, EfCoreScopeHeadSnapshot> HeadSnapshots { get; } = new(StringComparer.Ordinal);

   public List<EfCoreDeferredTrackedEntity> DeferredAdded { get; } = [];
}
