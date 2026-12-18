using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal readonly record struct EfCoreScopeHeadSnapshot(
   AuditScopeHeadEntity Head,
   bool WasAdded,
   long OriginalLastSequence,
   string OriginalLastHash,
   long OriginalUpdatedAtUtcTicks,
   long OriginalVersion,
   EntityState OriginalState);
