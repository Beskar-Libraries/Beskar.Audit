using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.mutable.struct", Template = "MutStruct {Key}")]
[AuditTemplate("de", "MutStruktur {Key}")]
public partial struct MutableStructEvent
{
   public string Key { get; set; }

   public long Version { get; set; }
}
