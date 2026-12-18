# Context & Operations

## Ambient Context

`AuditAmbientContext` flows request metadata across `async`/`await` boundaries via an immutable `AsyncLocal` stack. `AuditAmbientContextEnricher` is registered automatically by `AddBeskarAudit()`.

```csharp
using (AuditAmbientContext.Push(
   actorId: "u-mod",
   traceId: "trace-9001",
   correlationId: "req-42",
   clientIp: "198.51.100.42",
   userAgent: "Web/2.0",
   language: "de"))
{
   await recorder.RecordRawAsync("guild.note", "guild", "g-1", message: "Reviewed");
}
```

- Nested `Push(...)` calls inherit any unset fields from the outer scope and restore the previous frame on `Dispose()`.
- If `TraceId` is unset and `Activity.Current` is active, `AuditAmbientContextEnricher` copies `Activity.Current.TraceId`.
- Custom enrichers implement `IAuditContextEnricher` (`void Enrich(ref AuditContextData context)`) and register via `.AddContextEnricher<T>()` or `.AddContextEnricher(instance)`.

## Grouped Operations

`BeginOperation(...)` links all child audit records created inside its scope under a shared `AuditOperationId` and emits a completion summary record on `CompleteAsync()` / `DisposeAsync()`.

```csharp
await using var op = recorder.BeginOperation("guild.raid_cleanup", "guild", "g-42", actorId: "u-mod");
op.AddDetail("ticket", "INC-42");

await recorder.ForGuild("g-42").MemberBannedAsync("u-mod", "u-1", "a@b.com", "INV-1234", "Raid");

// Optional: op.MarkFailed("timeout"); or op.MarkCancelled(); (MarkFailed(Exception) is on concrete AuditOperationScope)
```

- Summary event codes are `<operationName>.completed`, `<operationName>.failed` (escalates severity to at least `Warning`), or `<operationName>.cancelled`.
- Nested operations automatically record `ParentOperationId`.
- Reconstruct a parent summary and chronological child list via `await reader.GetOperationTreeAsync(operationId, scopeFilter)`.

## Ad-Hoc Extra Fields

Attach unstructured key/value pairs without creating a new event type using `AuditExtraFieldsWriter`:

```csharp
await recorder.RecordAsync(in ev, extraFields: static (ref AuditExtraFieldsWriter w) =>
{
   w.Add("ticket", "INC-42");
   w.Add("retryCount", 2);
});
```

Read them back with `record.TryGetExtraString("ticket", out var value)`.
