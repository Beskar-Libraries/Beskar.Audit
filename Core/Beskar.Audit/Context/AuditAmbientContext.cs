using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Context;

/// <summary>
/// <see cref="AsyncLocal{T}"/> ambient audit context supporting nested scoped overrides with automatic restoration.
/// </summary>
public static class AuditAmbientContext
{
   private static readonly AsyncLocal<AuditAmbientScopeNode?> CurrentNode = new();

   /// <summary>Gets the active ambient context data for the current asynchronous flow.</summary>
   public static AuditContextData Current => GetActiveNode()?.Data ?? default;

   /// <summary>Gets whether at least one ambient audit scope is currently active.</summary>
   public static bool HasActiveScope => GetActiveNode() is not null;

   /// <summary>Pushes a nested ambient scope overriding any non-null fields until the returned guard is disposed.</summary>
   public static IDisposable Push(
      string? actorId = null,
      string? traceId = null,
      string? correlationId = null,
      AuditOperationId? operationId = null,
      string? clientIp = null,
      string? userAgent = null,
      string? language = null)
   {
      var overrides = new AuditContextData
      {
         ActorId = actorId,
         TraceId = traceId,
         CorrelationId = correlationId,
         OperationId = operationId,
         ClientIp = clientIp,
         UserAgent = userAgent,
         Language = language
      };

      return Push(in overrides);
   }

   /// <summary>Pushes a nested ambient scope merging non-null fields from <paramref name="overrides"/> with the current context.</summary>
   public static IDisposable Push(in AuditContextData overrides)
   {
      var parent = GetActiveNode();
      var previous = parent?.Data ?? default;

      var merged = new AuditContextData
      {
         ActorId = overrides.ActorId ?? previous.ActorId,
         TraceId = overrides.TraceId ?? previous.TraceId,
         CorrelationId = overrides.CorrelationId ?? previous.CorrelationId,
         OperationId = overrides.OperationId ?? previous.OperationId,
         ClientIp = overrides.ClientIp ?? previous.ClientIp,
         UserAgent = overrides.UserAgent ?? previous.UserAgent,
         Language = overrides.Language ?? previous.Language
      };

      var node = new AuditAmbientScopeNode(merged, parent);
      CurrentNode.Value = node;

      return new AuditAmbientScopeGuard(node);
   }

   internal static void UnwindDisposedScopes()
   {
      var head = CurrentNode.Value;
      var active = GetActiveNode(head);

      if (!ReferenceEquals(active, head))
      {
         CurrentNode.Value = active;
      }
   }

   private static AuditAmbientScopeNode? GetActiveNode()
      => GetActiveNode(CurrentNode.Value);

   private static AuditAmbientScopeNode? GetActiveNode(AuditAmbientScopeNode? node)
   {
      while (node is not null && node.IsDisposed)
      {
         node = node.Parent;
      }

      return node;
   }
}
