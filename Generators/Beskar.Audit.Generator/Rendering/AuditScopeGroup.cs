using Beskar.Audit.Generator.Models;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditScopeGroup(
   string scopeTypeRaw,
   string scopeTypePascal,
   string scopeTypeFqn,
   string scopeTypeShortName,
   List<AuditEventSpec> events)
{
   public string ScopeTypeRaw { get; } = scopeTypeRaw;

   public string ScopeTypePascal { get; } = scopeTypePascal;

   public string ScopeTypeFqn { get; } = scopeTypeFqn;

   public string ScopeTypeShortName { get; } = scopeTypeShortName;

   public List<AuditEventSpec> Events { get; } = events;
}
