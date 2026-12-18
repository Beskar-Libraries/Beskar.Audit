using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Example.Localization.Events;

[assembly: AuditEventTemplate(
   typeof(OrderRefundedEvent),
   "de-AT",
   "{ActorId} hat das Storno für Bestellung {OrderId} ({Amount} {Currency}) an {CustomerId} ({CustomerEmail}, Karte {CardNumber}) rückerstattet")]
