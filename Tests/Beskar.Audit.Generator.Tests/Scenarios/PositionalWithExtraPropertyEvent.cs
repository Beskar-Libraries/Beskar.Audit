using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("scenario.positional.extra", Template = "Order {Id}")]
[AuditTemplate("de", "Bestellung {Id}")]
public sealed partial record PositionalWithExtraPropertyEvent(string Id)
{
   public string? Notes { get; init; }
}
