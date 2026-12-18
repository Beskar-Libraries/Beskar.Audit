using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Grouping dimension for real-time audit anomaly and rate detection rules.
/// </summary>
[FastEnum]
public enum AuditRuleGroupBy : byte
{
   /// <summary>Groups events by actor within a single owning scope.</summary>
   ActorInScope = 0,

   /// <summary>Groups events by actor across all scopes.</summary>
   ActorGlobal = 1,

   /// <summary>Groups events by owning scope regardless of actor.</summary>
   Scope = 2,

   /// <summary>Groups events by originating client IP address.</summary>
   ClientIp = 3,

   /// <summary>Groups events by target entity within a single owning scope.</summary>
   TargetInScope = 4,

   /// <summary>Groups all matching events across the entire audit stream.</summary>
   Global = 5
}
