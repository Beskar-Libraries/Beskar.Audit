using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks a <c>partial</c> class, record, or struct for compile-time property-by-property audit diff generation.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false, Inherited = false)]
public sealed class AuditDiffAttribute(string code) : Attribute
{
   /// <summary>Stable machine-readable event code emitted for generated diffs.</summary>
   public string Code { get; } = code;

   /// <summary>Schema version of the generated diff payload.</summary>
   public int Version { get; set; } = 1;

   /// <summary>Logical event category assigned to generated diff records.</summary>
   public string? Category { get; set; }

   /// <summary>Default severity assigned to generated diff records.</summary>
   public AuditSeverity Severity { get; set; } = AuditSeverity.Info;

   /// <summary>Default owning scope type for generated diff records.</summary>
   public string? ScopeType { get; set; }
}
