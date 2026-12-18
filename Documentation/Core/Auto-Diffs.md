# Auto-Diffs

`[AuditDiff]` generates a reflection-free `IAuditDiffable<T>.WriteDiffJson(...)` implementation that emits only changed properties as `{ "changes": { "field": { "before": ..., "after": ... } }, "changedCount": N }`.

## Declaration

```csharp
[AuditDiff(
   "guild.settings.updated",
   Version = 1,
   Category = "guild",
   Severity = AuditSeverity.Notice,
   ScopeType = "guild")]
public readonly partial record struct GuildSettings(
   string Name,
   int MaxMembers,
   IReadOnlyList<string> Tags,
   [property: AuditPersonalData] string OwnerEmail,
   [property: AuditIgnore] string CachedEtag);
```

## Recording a Diff

```csharp
var record = await recorder.RecordDiffAsync(
   scopeType: "guild",
   scopeId: "g-42",
   actorId: "u-owner",
   targetId: "g-42",
   before: in previous,
   after: in current);
```

When a scope facade exists (`ForGuild`), call `await recorder.ForGuild("g-42").RecordDiffAsync(actorId, targetId, in before, in after)`.

## Behavior

- **Unchanged skip**: Returns `null` without writing when `changedCount == 0`, unless `recordWhenUnchanged: true` is passed.
- **Collection & dictionary equality**: Arrays/lists compare by element sequence (`SequenceEqual`), sets by set equality (`SetEquals`), and `string`-keyed dictionaries by key/value content rather than reference identity.
- **Privacy attributes**: `[AuditRedact]`, `[AuditHash]`, `[AuditPersonalData]`, `[AuditIgnore]`, and `[AuditPropertyName]` are honored on both `before` and `after` values.
- **Initial creation**: Pass `default(GuildSettings)` as `before` to capture the full initial field snapshot for [Time-Travel](Time-Travel.md) reconstruction.

See [Beskar.Audit.Example.TimeTravel](../../Examples/Beskar.Audit.Example.TimeTravel/Program.cs).
