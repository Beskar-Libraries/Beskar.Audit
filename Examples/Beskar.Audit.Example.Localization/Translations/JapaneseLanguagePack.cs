using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Example.Localization.Events;

[assembly: AuditEventTemplate(
   typeof(OrderRefundedEvent),
   "ja",
   "{ActorId} が注文 {OrderId}（{Amount} {Currency}）を {CustomerId}（{CustomerEmail}、カード {CardNumber}）へ返金しました")]

[assembly: AuditEventTemplate(
   typeof(RolePromotedEvent),
   "ja",
   "{ActorId} が {MemberId} を {NewRole} に昇格させました")]
