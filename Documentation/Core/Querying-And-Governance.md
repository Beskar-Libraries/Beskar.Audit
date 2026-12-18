# Querying & Governance

## `AuditQuery` & Keyset Pagination

`IAuditReader` supports streaming (`QueryAsync`), cursor-paged reads (`QueryPageAsync`), counts (`CountAsync`), and chain verification (`VerifyChainAsync`).

```csharp
var page1 = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "guild",
   ScopeId = "g-42",
   MinSeverity = AuditSeverity.Notice,
   EventCodes = ["guild.member.banned", "guild.settings.updated"],
   SearchText = "raid",
   SortDirection = AuditSortDirection.Descending,
   Limit = 50
});

var page2 = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "guild",
   ScopeId = "g-42",
   Cursor = page1.NextCursor,
   Limit = 50
});
```

- **Filters**: `ScopeType`, `ScopeId`, `ActorId`, `TargetId`, `SubjectId`, `Category`, `OperationId`, `MinSeverity`, `FromUtc`, `ToUtc`, `EventCodes`, `SearchText`.
- **Keyset cursor (`AuditCursor`)**: Base64Url-encoded `(OccurredAtUtcTicks, RecordId)` pair avoiding `OFFSET` drift and O(N) skip scans. Serialize with `.ToString()` and parse via `AuditCursor.TryParse(token, CultureInfo.InvariantCulture, out var cursor)`. When `Cursor` is set, `Offset` is ignored.

## Tenant Isolation & Meta-Auditing

```csharp
// Hard-locks every query, count, and chain verification to tenant:acme
var governed = reader
   .ForScope("tenant", "acme")
   .WithReadAuditing(recorder, () => currentUser.Id);
```

- `ScopedAuditReader` (`ForScope(...)`) unconditionally overwrites `ScopeType`/`ScopeId` on every query and rejects `AuditScopeKey.Global`.
- `AuditingAuditReader` (`WithReadAuditing(...)`) writes an `audit.log.queried` (`Notice`, scope `audit_access`) meta-audit entry on every `QueryAsync` and `QueryPageAsync` call, with `AsyncLocal` recursion suppression.

## Retention & Legal Holds

`AuditRetentionPolicy` defines per-severity TTLs (`Trace`: 30d, `Info`/`Notice`: 365d, `Warning`: 2y, `Critical`: 5y, `Security`: 7y), case-insensitive `CategoryRetention` overrides, and `LegalHoldScopes` that are never purged:

```csharp
var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(90) };
policy.CategoryRetention["billing"] = TimeSpan.FromDays(365 * 7);
policy.PlaceLegalHold(new AuditScopeKey("tenant", "acme"));

var purged = await purgeable.PurgeExpiredAsync(policy);
```

Supported by `InMemoryAuditSink`, `FileAuditSink`, `EfCoreAuditReader<TContext>`, and `PostgresAuditReader`.
