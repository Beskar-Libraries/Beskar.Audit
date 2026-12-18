using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Attributes;

/// <summary>
/// Marks a <c>partial</c> struct, record struct, class, or record as a source-generated strongly-typed audit event.
/// </summary>
[AttributeUsage(AttributeTargets.Struct | AttributeTargets.Class, AllowMultiple = false, Inherited = false)]
public sealed class AuditEventAttribute(string code) : Attribute
{
   /// <summary>Stable machine-readable event code (for example, <c>guild.member.added</c>).</summary>
   public string Code { get; } = code;

   /// <summary>Schema version of the event payload for forward-compatible upcasting.</summary>
   public int Version { get; set; } = 1;

   /// <summary>Logical event category used for filtering, retention, and SIEM export.</summary>
   public string? Category { get; set; }

   /// <summary>Default severity assigned when recording this event.</summary>
   public AuditSeverity Severity { get; set; } = AuditSeverity.Info;

   /// <summary>Default message template with compile-time validated property placeholders.</summary>
   public string? Template { get; set; }

   /// <summary>Default owning scope type (for example, <c>guild</c> or <c>tenant</c>).</summary>
   public string? ScopeType { get; set; }

   /// <summary>BCP-47 language tag for <see cref="Template"/>.</summary>
   public string? DefaultLanguage { get; set; }
}
