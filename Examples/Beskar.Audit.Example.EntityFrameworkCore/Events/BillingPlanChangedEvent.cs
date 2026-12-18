using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.EntityFrameworkCore.Events;

[AuditEvent(
   "billing.plan.changed",
   Category = "billing",
   Severity = AuditSeverity.Notice,
   Template = "{ActorId} switched tenant {TenantId} from {PreviousPlan} to {NewPlan}")]
public readonly partial record struct BillingPlanChangedEvent(
   [property: AuditScope("tenant")] string TenantId,
   [property: AuditActor] string ActorId,
   string PreviousPlan,
   string NewPlan,
   decimal MonthlyUsd);
