using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal sealed record EfCoreDeferredTrackedEntity(
   EntityEntry Entry,
   IAuditTrackedEntity Tracked,
   Type ClrType,
   Dictionary<string, EfCoreTrackedPropertyPolicy> Policies,
   AuditContextData Context,
   DateTimeOffset OccurredAtUtc);
