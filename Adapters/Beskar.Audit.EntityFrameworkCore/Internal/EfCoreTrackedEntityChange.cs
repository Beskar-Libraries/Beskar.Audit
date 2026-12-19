using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal readonly record struct EfCoreTrackedEntityChange(
   EntityEntry Entry,
   EntityState EffectiveState);
