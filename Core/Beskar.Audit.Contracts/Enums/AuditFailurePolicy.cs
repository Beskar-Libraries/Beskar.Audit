using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Failure handling behavior when an audit sink write encounters an error.
/// </summary>
[FastEnum]
public enum AuditFailurePolicy : byte
{
   /// <summary>Propagates write exceptions to the caller (fail-closed default).</summary>
   Throw = 0,

   /// <summary>Routes failed writes to a configured fallback or dead-letter sink.</summary>
   Fallback = 1,

   /// <summary>Suppresses sink exceptions and reports them through metrics or callbacks.</summary>
   Ignore = 2
}
