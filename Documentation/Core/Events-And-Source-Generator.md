# Events & Source Generator

`Beskar.Audit.Generator` is a `netstandard2.0` Roslyn incremental generator bundled with `Beskar.Audit`. It emits reflection-free UTF-8 JSON serializers/deserializers, metadata extractors, scope facades, and an assembly-wide `AuditEventCatalog` at compile time.

## Declaring an Event

Mark a `partial` `record struct`, `struct`, `record`, or `class` with `[AuditEvent]`:

```csharp
[AuditEvent(
   "guild.member.added",
   Version = 2,
   Category = "guild",
   Severity = AuditSeverity.Info,
   Template = "{ActorId} added {MemberId} as {RoleName}")]
public readonly partial record struct MemberAddedEvent(
   [property: AuditScope("guild")] string GuildId,
   [property: AuditActor, AuditEntity("user")] string ActorId,
   [property: AuditTarget, AuditSubject, AuditEntity("user")] string MemberId,
   [property: AuditPropertyName("role_label")] string RoleName,
   [property: AuditIgnore] string ScratchNote);
```

## Member Attributes

| Attribute | Effect |
| --- | --- |
| `[AuditScope("type")]` | Maps the property to `ScopeType` / `ScopeId` and generates `recorder.For<Type>(scopeId)` facade methods. |
| `[AuditActor]` | Maps the property to `AuditRecord.ActorId`. |
| `[AuditTarget]` | Maps the property to `AuditRecord.TargetId`. |
| `[AuditSubject]` | Maps the property to `AuditRecord.SubjectId` for GDPR crypto-shredding (defaults to `TargetId ?? ActorId` when omitted). |
| `[AuditEntity("type")]` | Registers the field in `AuditEventCatalog.CreateEntityExtractors()` for batch hydration. |
| `[AuditPropertyName("json")]` | Overrides the camelCase JSON property name. |
| `[AuditIgnore]` | Excludes the property from JSON serialization, templates, and diffs. |
| `[AuditAllowPlaintext]` | Suppresses `BA0007` when a property name matches a sensitive keyword intentionally. |

## Generated APIs

- `IAuditEvent<T>` on the event type: `WritePayloadJson`, `ExtractMetadata`, `FormatMessage`, `TryReadPayloadJson`.
- C# 14 `extension(IAuditRecorder)` methods in `Beskar.Audit.Generated` (emitted for `public` positional primary-constructor events with `public` parameter types):
  - Top-level: `await recorder.RecordMemberAddedAsync(...)`
  - Scoped facade: `await recorder.ForGuild("g-1").MemberAddedAsync(...)` (strips a leading scope-name prefix from the event type name automatically).
- `AuditEventCatalog.Instance`: descriptor lookup, translation coverage, localized formatting, and entity extractors.

## Supported Property Types

Primitives (`string`, `bool`, numeric types, `char`), `Guid`, `DateTime`, `DateTimeOffset`, `TimeSpan`, `DateOnly`, `TimeOnly`, enums, any `IParsable<T>` (implicit or explicit, including `[TypeSafeId]`), arrays, `List<T>` / `IReadOnlyList<T>` / `HashSet<T>`, `Dictionary<string, T>`, nullable variants, and nested DTOs up to depth 3.

## Diagnostics

| ID | Severity | Condition |
| --- | --- | --- |
| `BA0001` | Error | Duplicate `EventCode` across types in the assembly. |
| `BA0002` | Error | `[AuditEvent]` type is not `partial`. |
| `BA0003` | Error | `[AuditDiff]` type is not `partial`. |
| `BA0004` | Error | More than one member carries the same role (`AuditScope`, `AuditActor`, `AuditTarget`, `AuditSubject`). |
| `BA0005` | Error | Member combines more than one of `[AuditRedact]`, `[AuditHash]`, `[AuditPersonalData]`. |
| `BA0006` | Error | Empty or whitespace `EventCode`. |
| `BA0007` | Warning | Unprotected string/`IPAddress` property matches a sensitive token (`password`, `secret`, `apikey`, `accesstoken`, `refreshtoken`, `authtoken`, `bearertoken`, `email`, `iban`, `ssn`, etc.). |
| `BA0008` | Warning | Missing translation for a declared language (`Strict = false`). |
| `BA0009` | Error | Template placeholder `{Name}` does not match any non-ignored property. |
| `BA0010` | Error | Duplicate template declared for the same language on an event. |
| `BA0011` | Error | Missing translation for a declared language (`Strict = true`). |
| `BA0012` | Error | Unsupported `[AuditEvent]` or `[AuditDiff]` type shape (generic, abstract, static, `ref struct`, interface, or non-public/inaccessible type or constructor). |

See [Beskar.Audit.Example.Core](../../Examples/Beskar.Audit.Example.Core/Program.cs).
