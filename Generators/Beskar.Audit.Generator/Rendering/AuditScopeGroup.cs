using Beskar.Audit.Generator.Models;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditScopeGroup(
   string scopeTypeRaw,
   string scopeTypePascal,
   string scopeTypeFqn,
   string scopeClrTypeFqn,
   string scopeTypeShortName,
   List<AuditEventSpec> events)
{
   public string ScopeTypeRaw { get; } = scopeTypeRaw;

   public string ScopeTypePascal { get; } = scopeTypePascal;

   public string ScopeTypeFqn { get; set; } = scopeTypeFqn;

   public string ScopeClrTypeFqn { get; } = scopeClrTypeFqn;

   public string ScopeTypeShortName { get; } = scopeTypeShortName;

   public List<AuditEventSpec> Events { get; } = events;
}
