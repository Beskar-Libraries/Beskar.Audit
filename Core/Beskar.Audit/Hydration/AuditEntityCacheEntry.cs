using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Hydration;

internal readonly record struct AuditEntityCacheEntry(
   AuditResolvedEntity? Entity,
   DateTimeOffset ExpiresAtUtc);
