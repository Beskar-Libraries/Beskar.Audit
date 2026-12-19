using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("entity.scenario.numeric")]
public readonly partial record struct NumericEntityEvent(
   [property: AuditEntity("order")] long OrderNumber,
   [property: AuditEntity("account"), AuditPropertyName("acct_ref")] string AccountRef,
   [property: AuditEntity("user")] string? OptionalUser,
   NestedAuditPayload? Meta);
