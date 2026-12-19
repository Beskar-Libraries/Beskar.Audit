using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.partial.class", Template = "Class {RequiredTitle}")]
[AuditTemplate("de", "Klasse {RequiredTitle}")]
public sealed partial class PartialClassEvent
{
   public required string RequiredTitle { get; init; }

   public int OptionalScore { get; set; }

   public string InternalStamp { get; private set; } = "initial-stamp";

   public string ComputedSummary => $"{RequiredTitle}:{OptionalScore}";

   public static string StaticConstant => "never-serialized";

   public string this[int index] => RequiredTitle;

   public void UpdateStamp(string stamp)
      => InternalStamp = stamp;
}
