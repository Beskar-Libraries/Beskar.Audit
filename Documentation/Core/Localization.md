# Localization

Audit events store language-neutral structured JSON once and render localized messages in any language on read or write with compile-time validation.

## Assembly Configuration

Declare supported languages once per assembly:

```csharp
[assembly: AuditSupportedLanguages("en", "de", "fr", "ja", DefaultLanguage = "en", Strict = true)]
```

- `Strict = true` fails compilation (`BA0011`) if any event with templates is missing a declared language.
- `Strict = false` emits warnings (`BA0008`) for incremental rollout.
- Placeholder typos (`{NonExistent}`) always fail compilation (`BA0009`), and duplicate language definitions fail with `BA0010`.

## Authoring Translations (Three Ways)

1. **Inline on the event**:
   ```csharp
   [AuditEvent("order.refunded", Template = "{ActorId} refunded {OrderId}")]
   [AuditTemplate("de", "{ActorId} hat {OrderId} erstattet")]
   public readonly partial record struct OrderRefundedEvent(...);
   ```
2. **Separate per-language partial file** (`OrderRefundedEvent.fr.cs`):
   ```csharp
   [AuditTemplate("fr", "{ActorId} a remboursé {OrderId}")]
   public readonly partial record struct OrderRefundedEvent;
   ```
3. **Drop-in assembly language pack** (add a new language later without editing existing event files):
   ```csharp
   [assembly: AuditEventTemplate(typeof(OrderRefundedEvent), "ja", "{ActorId} が {OrderId} を返金しました")]
   [assembly: AuditEventTemplate(typeof(OrderRefundedEvent), "de-AT", "{ActorId} hat Storno für {OrderId} rückerstattet")]
   ```

## Rendering, BCP-47 Fallback & `Accept-Language`

```csharp
// Exact or parent fallback: de-AT -> de -> en
var text = AuditEventCatalog.FormatRecord(record, "de-AT", redactor);

// Pass protector to reveal [AuditPersonalData] for authorized compliance viewers
var revealed = AuditEventCatalog.FormatRecord(record, "de", redactor, protector);

// Negotiate directly from an HTTP Accept-Language header
var negotiated = AuditEventCatalog.FormatRecordForAcceptLanguage(
   record, "es-MX, fr-CA;q=0.9, en;q=0.5", redactor);

// External runtime override (CMS, database, .resx) without recompiling
var custom = AuditEventCatalog.FormatRecordLocalized(
   record, code => cmsTemplates.GetValueOrDefault(code));
```

- Write-time default language comes from `AuditAmbientContext.Push(language: ...)` → `AuditRecorderOptions.DefaultLanguage` → assembly default.
- Inspect completeness programmatically via `AuditEventCatalog.GetTranslationCoverage()`.
- Low-level span helpers (`Normalize`, `GetParent`, `ResolveBest`, `ParseAcceptLanguage`, `NegotiateAcceptLanguage`) live on `AuditLanguage`.

See [Beskar.Audit.Example.Localization](../../Examples/Beskar.Audit.Example.Localization/Program.cs).
