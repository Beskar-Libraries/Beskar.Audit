using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public partial class MultiLevelContainer
{
   [AuditEvent("shape.nested.protinternal", Template = "ProtInt {Code}")]
   [AuditTemplate("de", "ProtIntDE {Code}")]
   protected internal readonly partial record struct ProtectedInternalNestedEvent(string Code);

   public partial class MiddleContainer
   {
      [AuditEvent("shape.nested.threelevel", Template = "Deep {Leaf}")]
      [AuditTemplate("de", "Tief {Leaf}")]
      public readonly partial record struct InnerNestedEvent(string Leaf, int Depth);
   }
}
