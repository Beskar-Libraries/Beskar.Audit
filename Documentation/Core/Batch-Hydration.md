# Batch Hydration

Audit records store stable entity IDs (for example, `u-mod`, `u-raider`) rather than mutable display names or avatars. `AuditBatchHydrator` resolves all entity references across a page in one concurrent batch call per entity type (zero N+1 queries).

## Implementing a Batch Resolver

```csharp
public sealed class UserDirectoryResolver : IAuditBatchEntityResolver
{
   public string EntityType => "user";

   public async ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      var users = await db.Users.Where(u => ids.Contains(u.Id)).ToListAsync(ct);

      return users.ToDictionary(
         u => u.Id,
         u => new AuditResolvedEntity
         {
            EntityType = EntityType,
            Id = u.Id,
            DisplayName = u.DisplayName,
            AvatarUrl = u.AvatarUrl,
            Raw = u
         },
         StringComparer.Ordinal);
   }
}
```

For inline wiring without a class, use `DelegateAuditBatchEntityResolver`.

## Registration & Caching

```csharp
services.AddBeskarAudit()
   .AddCachingEntityResolver(
      userResolver,
      ttl: TimeSpan.FromMinutes(2),
      negativeTtl: TimeSpan.FromSeconds(30),
      maxEntries: 10_000,
      extractors: [.. AuditEventCatalog.CreateEntityExtractors()]);
```

- `CachingAuditBatchEntityResolver` forwards only cache-miss IDs to the inner resolver, caches missing IDs for `negativeTtl`, exposes `CacheHits`/`CacheMisses`, and supports `Invalidate(id)` / `Clear()`.
- Built-in extractors (`AuditEntityIdExtractors`): `Actor`, `Target`, `ActorAndTarget`, `Subject`, `Scope`, `ExtraField`, `PayloadField`, `Custom`.
- Pass `deletedFallbackFactory` and `onResolverError` to `AuditBatchHydrator` for graceful deleted-entity placeholders and resolver fault isolation.

## Consuming a Hydrated Page

```csharp
var page = await hydratedReader.QueryHydratedPageAsync(query);

page.TryGetActor(record, out var actor);
page.TryGetTarget(record, out var target);
page.TryGetRaw<UserDto>("user", record.ActorId, out var dto);
var name = page.GetDisplayName("user", record.ActorId, fallback: "Unknown");

// Boundary-safe replacement (never corrupts substrings like u-1 inside u-10)
var uiLine = page.FormatMessageWithDisplayNames(
   record,
   baseMessageFormatter: r => AuditEventCatalog.FormatRecord(r, "de", redactor));
```

See [Beskar.Audit.Example.Core](../../Examples/Beskar.Audit.Example.Core/Program.cs) and [Beskar.Audit.Example.Localization](../../Examples/Beskar.Audit.Example.Localization/Program.cs).
