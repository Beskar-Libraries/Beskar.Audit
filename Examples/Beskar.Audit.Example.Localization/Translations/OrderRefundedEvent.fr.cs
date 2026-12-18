using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Example.Localization.Events;

[AuditTemplate("fr", "{ActorId} a remboursé la commande {OrderId} ({Amount} {Currency}) à {CustomerId} ({CustomerEmail}, carte {CardNumber})")]
public readonly partial record struct OrderRefundedEvent;
