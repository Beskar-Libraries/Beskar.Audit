using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Severity level classifying the operational or security importance of an audit event.
/// </summary>
[FastEnum]
public enum AuditSeverity : byte
{
   /// <summary>Fine-grained diagnostic audit activity.</summary>
   Trace = 0,

   /// <summary>Routine informational domain activity.</summary>
   Info = 1,

   /// <summary>Significant normal state change worth highlighting.</summary>
   Notice = 2,

   /// <summary>Unexpected or policy-sensitive action requiring attention.</summary>
   Warning = 3,

   /// <summary>High-impact administrative or destructive action.</summary>
   Critical = 4,

   /// <summary>Security-critical authentication, authorization, or integrity event.</summary>
   Security = 5
}
