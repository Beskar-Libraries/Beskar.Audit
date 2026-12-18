using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.TimeTravel.Models;

[AuditDiff("saas.subscription.changed", Category = "billing", Severity = AuditSeverity.Notice, ScopeType = "account")]
public readonly partial record struct SubscriptionState(
   string Plan,
   int Seats,
   decimal MonthlyUsd,
   string Region,
   [property: AuditPersonalData] string BillingContactEmail,
   [property: AuditIgnore] string LastSyncedEtag);
