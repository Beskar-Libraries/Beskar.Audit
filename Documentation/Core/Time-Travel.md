# Time-Travel

Reconstruct any entity's historical state, compare two points in time, or inspect a single field's mutation timeline over any `IAuditReader`.

## APIs

All three methods are exposed as `IAuditReader` extension members in `Beskar.Audit.TimeTravel` (and directly on `AuditTimeTravel`):

```csharp
var scope = new AuditScopeKey("account", "acct-42");

// 1. Reconstruct state at an exact timestamp
var snapshot = await reader.ReconstructStateAtAsync(scope, "acct-42", asOfUtc, protector: protector);
var json = snapshot.ToJson(); // deterministically key-ordered JSON
snapshot.TryGetField("seats", out var seats);

// 2. Compare two points in time (single forward scan when fromUtc <= toUtc)
var delta = await reader.CompareStatesAsync(scope, "acct-42", tuesdayUtc, fridayUtc, protector: protector);

foreach (var change in delta.ChangedFields)
{
   Console.WriteLine($"{change.Key}: {change.Value.Before?.RawJson} -> {change.Value.After?.RawJson}");
}

// 3. Single-field chronological history
var history = await reader.GetFieldHistoryAsync(scope, "acct-42", "seats");
```

## Replay Semantics

- Accepts both `[AuditDiff]` / `SaveChangesInterceptor` payloads (`{ "changes": { "field": { "before": ..., "after": ... } } }`) and flat snapshot event payloads.
- Events whose `EventCode` ends with `.deleted` mark `snapshot.IsDeleted = true` and `snapshot.DeletedAtUtc`; a subsequent non-delete event clears `IsDeleted`.
- Encrypted `[AuditPersonalData]` values (`enc:v1:...`) render as `"[PERSONAL_DATA]"` when `protector` is `null`, decrypt when `protector` is supplied, and render as `"[ERASED]"` once the subject's key has been shredded.
- Requires a non-global `AuditScopeKey` (`ScopeId` must be non-empty).

See [Beskar.Audit.Example.TimeTravel](../../Examples/Beskar.Audit.Example.TimeTravel/Program.cs).
