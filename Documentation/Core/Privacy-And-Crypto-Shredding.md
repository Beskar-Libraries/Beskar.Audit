# Privacy & Crypto-Shredding

Three mutually exclusive member attributes (`BA0005` if combined) protect sensitive data before it ever leaves the recorder.

## Redaction & One-Way Hashing

```csharp
public readonly partial record struct UserInviteEvent(
   [property: AuditRedact(AuditRedactionMode.Email)] string Email,      // a***@example.com
   [property: AuditRedact(AuditRedactionMode.Last4)] string CardNumber, // ***9042
   [property: AuditRedact(AuditRedactionMode.Full, Mask = "[HIDDEN]")] string Pin,
   [property: AuditRedact(AuditRedactionMode.Remove)] string TempToken, // omitted / null
   [property: AuditHash] string ApiSecret);                             // sha256:<hex>
```

- `DefaultAuditRedactor.Instance` uses unkeyed SHA-256.
- Configure a keyed HMAC-SHA256 redactor (prevents rainbow-table reversal while keeping correlation deterministic) via `.UseKeyedRedactor("your-secret")`.

## GDPR Crypto-Shredding (`[AuditPersonalData]`)

Immutable hash-chained audit logs cannot be edited or deleted per user without breaking chain integrity. Crypto-shredding solves this by encrypting `[AuditPersonalData]` fields with a per-subject 256-bit AES-256-GCM key (`enc:v1:<subjectId>:<base64(nonce|tag|ciphertext)>`) authenticated with length-prefixed AAD covering `subjectId` and `propertyName`.

```csharp
services.AddBeskarAudit()
   .AddInMemorySink(registerAsReader: true)
   .UseCryptoShredding(); // ephemeral InMemoryAuditSubjectKeyStore; in production pair with .AddEfCoreSubjectKeyStore<AppDbContext>(masterKek32)
```

- **Read as regular user** (no protector): `AuditEventCatalog.FormatRecord(...)` and `AuditTimeTravel` mask encrypted values as `[PERSONAL_DATA]`; calling raw `record.TryReadPayload<T>(out var ev, protector: null)` leaves the stored `"enc:v1:..."` envelope intact on string properties.
- **Read as authorized auditor** (`protector` supplied): `record.TryReadPayload<T>(out var ev, protector: protector)` decrypts plaintext (including non-string `[AuditPersonalData]` types).
- **Right to be forgotten**: `keyStore.ShredSubject("user-42")` zeroes and permanently deletes the subject's DEK and tombstones the subject (`GetOrCreateKey` fails closed afterwards).
- Every historical record for `"user-42"` now decrypts to `[ERASED]` while the hash chain and signed checkpoints remain 100% valid.
- If no `IAuditPersonalDataProtector` is configured, `[AuditPersonalData]` fails closed and redacts to `"***"`. Note that `UseCryptoShredding()` alone uses an ephemeral `InMemoryAuditSubjectKeyStore` (restarting the process loses DEKs); configure `AddEfCoreSubjectKeyStore<TContext>(masterKek32)` or a durable `IAuditSubjectKeyStore` in production.

See [Beskar.Audit.Example.Core](../../Examples/Beskar.Audit.Example.Core/Program.cs) and [Entity Framework Core](../Adapters/EntityFrameworkCore.md).
