using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal readonly record struct EfCoreDirtyEntrySnapshot(
   EntityEntry Entry,
   EntityState OriginalState,
   List<(PropertyEntry Property, object? OriginalValue)>? ModifiedProperties);
