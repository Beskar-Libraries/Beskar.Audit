namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Stack-allocated ambient context populated by enrichers during audit event recording.
/// </summary>
public struct AuditContextData
{
   /// <summary>Ambient actor identifier when not explicitly supplied by the event.</summary>
   public string? ActorId;

   /// <summary>Distributed tracing identifier (for example, W3C TraceId).</summary>
   public string? TraceId;

   /// <summary>Logical correlation identifier spanning related requests or operations.</summary>
   public string? CorrelationId;

   /// <summary>Active grouped audit operation identifier, when inside an operation scope.</summary>
   public AuditOperationId? OperationId;

   /// <summary>Originating client IP address.</summary>
   public string? ClientIp;

   /// <summary>Originating client user-agent string.</summary>
   public string? UserAgent;

   /// <summary>Preferred BCP-47 language tag for rendering localized audit messages.</summary>
   public string? Language;
}
