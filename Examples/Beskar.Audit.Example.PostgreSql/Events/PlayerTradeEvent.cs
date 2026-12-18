using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.PostgreSql.Events;

[AuditEvent(
   "economy.trade.completed",
   Category = "economy",
   Severity = AuditSeverity.Info,
   Template = "{SellerId} sold {ItemName} to {BuyerId} for {GoldAmount} gold")]
public readonly partial record struct PlayerTradeEvent(
   [property: AuditScope("realm")] string RealmId,
   [property: AuditActor] string SellerId,
   [property: AuditTarget] string BuyerId,
   string ItemName,
   long GoldAmount);
