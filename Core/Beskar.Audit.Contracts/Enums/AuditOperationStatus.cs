using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Execution status of a grouped audit operation scope.
/// </summary>
[FastEnum]
public enum AuditOperationStatus : byte
{
   /// <summary>Operation is currently active.</summary>
   InProgress = 0,

   /// <summary>Operation completed without failure.</summary>
   Succeeded = 1,

   /// <summary>Operation terminated with a failure.</summary>
   Failed = 2,

   /// <summary>Operation was cancelled before completion.</summary>
   Cancelled = 3
}
