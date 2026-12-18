using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Upcasting.Events;

[AuditEvent(
   "billing.payment.charged",
   Version = 3,
   Category = "billing",
   Severity = AuditSeverity.Notice,
   Template = "{ActorId} charged {CustomerFirstName} {CustomerLastName} {Amount} {Currency}")]
public readonly partial record struct PaymentChargedEvent(
   [property: AuditScope("tenant")] string TenantId,
   [property: AuditActor] string ActorId,
   string CustomerFirstName,
   string CustomerLastName,
   decimal Amount,
   string Currency);
