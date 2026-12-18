using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.Localization.Events;

[AuditEvent(
   "commerce.order.refunded",
   Category = "commerce",
   Severity = AuditSeverity.Notice,
   Template = "{ActorId} refunded order {OrderId} ({Amount} {Currency}) to {CustomerId} ({CustomerEmail}, card {CardNumber})")]
[AuditTemplate("de", "{ActorId} hat Bestellung {OrderId} ({Amount} {Currency}) an {CustomerId} ({CustomerEmail}, Karte {CardNumber}) erstattet")]
public readonly partial record struct OrderRefundedEvent(
   [property: AuditScope("store")] string StoreId,
   [property: AuditActor, AuditEntity("user")] string ActorId,
   [property: AuditTarget, AuditSubject, AuditEntity("user")] string CustomerId,
   string OrderId,
   decimal Amount,
   string Currency,
   [property: AuditPersonalData] string CustomerEmail,
   [property: AuditRedact(AuditRedactionMode.Last4)] string CardNumber);
