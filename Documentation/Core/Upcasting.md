# Upcasting

Audit logs are immutable and hash-chained, so historical records cannot be rewritten in place when event schemas evolve (`v1` → `v2` → `v3`). `AuditUpcasterPipeline` transforms historical UTF-8 JSON payloads on read while keeping stored bytes and hash chains untouched.

## Implementing an Upcaster

Implement `IAuditEventUpcaster` (or register an inline `AuditUpcasterTransform` delegate):

```csharp
public sealed class PaymentV1ToV2Upcaster : IAuditEventUpcaster
{
   public string EventCode => "billing.payment.charged";

   public int FromVersion => 1;

   public int ToVersion => 2;

   public ReadOnlyMemory<byte> Upcast(ReadOnlySpan<byte> utf8Json)
   {
      // Read v1 JSON with Utf8JsonReader / JsonDocument and emit v2 JSON via Utf8JsonWriter
   }
}
```

## Registration & Chaining

```csharp
services.AddBeskarAudit()
   .AddUpcaster(new PaymentV1ToV2Upcaster())
   .AddUpcaster("billing.payment.charged", fromVersion: 2, toVersion: 3, static utf8 => ConvertCentsToDecimal(utf8));
```

## Reading Upcasted Payloads

```csharp
var v3Utf8 = upcasterPipeline.Upcast(
   record.EventCode,
   record.EventVersion,
   PaymentChargedEvent.EventVersion,
   record.PayloadUtf8);

PaymentChargedEvent.TryReadPayloadJson(v3Utf8.Span, out var typedEvent);
```

- Steps chain automatically (`v1 -> v2 -> v3`) until `targetVersion` is reached (never overshooting `targetVersion` if a step jumps past it) or no further step exists.
- If `currentVersion >= targetVersion`, the input `ReadOnlyMemory<byte>` is returned directly with zero allocation.
- Guarded against cyclic registrations (throws `ArgumentException` if a step does not advance `ToVersion > FromVersion`).

See [Beskar.Audit.Example.Upcasting](../../Examples/Beskar.Audit.Example.Upcasting/Program.cs).
